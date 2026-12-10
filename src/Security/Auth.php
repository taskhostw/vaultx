<?php

declare(strict_types=1);

namespace VaultX\Security;

use VaultX\Config\Env;
use VaultX\Http\ApiException;

final class Auth
{
    private const int RATE_LIMIT_SHARDS = 16; // Fixed max 16 inodes regardless of attacker IP count

    /**
     * Precomputed Argon2id dummy hash (m=19456, t=3, p=1) so unknown usernames execute ONLY password_verify(),
     * matching the exact timing profile of an existing user with an incorrect password (eliminates timing oracle).
     */
    private const string DUMMY_ARGON2ID_HASH = '$argon2id$v=19$m=19456,t=3,p=1$WExQa1JNRENBOHltUkxuZg$8QLvYudiepSA+uFzJvzKqKmXz/KYVwfbG9S+XOE8A9Y';

    public static function hasSessionCookie(): bool
    {
        $secure = self::shouldUseSecureCookie();
        $name = $secure ? '__Host-vaultx_sid' : 'vaultx_sid';
        return isset($_COOKIE[$name]) && is_string($_COOKIE[$name]) && $_COOKIE[$name] !== '';
    }

    public static function isHttpsRequest(): bool
    {
        if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
            return true;
        }
        if ((int) ($_SERVER['SERVER_PORT'] ?? 0) === 443) {
            return true;
        }
        if (
            Env::getBool('TRUST_PROXY_HEADERS', false)
            && strtolower((string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https'
        ) {
            return true;
        }
        return false;
    }

    public static function shouldUseSecureCookie(): bool
    {
        $setting = strtolower(trim((string) Env::get('COOKIE_SECURE', 'auto')));
        return match ($setting) {
            'true', '1', 'yes', 'on' => true,
            'false', '0', 'no', 'off' => false,
            default => self::isHttpsRequest(),
        };
    }

    public static function startSession(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            self::enforceSessionLifetimes();
            return;
        }

        $secure = self::shouldUseSecureCookie();
        $idleTimeout = max(300, Env::getInt('SESSION_IDLE_TIMEOUT', 1800));
        $lifetime = max($idleTimeout, Env::getInt('SESSION_LIFETIME', 43200));

        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.use_trans_sid', '0');
        ini_set('session.gc_maxlifetime', (string) $lifetime);

        // __Host- cookie prefix is enforced by modern browsers over HTTPS
        session_name($secure ? '__Host-vaultx_sid' : 'vaultx_sid');

        session_set_cookie_params([
            'lifetime' => 0, // Session cookie (expires on browser close; server enforces idle + absolute TTL)
            'path' => '/',
            'domain' => '',
            'secure' => $secure,
            'httponly' => true,
            'samesite' => 'Strict',
        ]);

        session_start();
        self::enforceSessionLifetimes();
    }

    private static function enforceSessionLifetimes(): void
    {
        $now = time();
        $idleTimeout = max(300, Env::getInt('SESSION_IDLE_TIMEOUT', 1800));
        $maxLifetime = max($idleTimeout, Env::getInt('SESSION_LIFETIME', 43200));

        if (!isset($_SESSION['created_at'])) {
            $_SESSION['created_at'] = $now;
            $_SESSION['last_seen'] = $now;
            return;
        }

        $createdAt = (int) $_SESSION['created_at'];
        $lastSeen = (int) ($_SESSION['last_seen'] ?? $createdAt);

        if (($now - $lastSeen) > $idleTimeout || ($now - $createdAt) > $maxLifetime) {
            self::destroySessionData();
            session_regenerate_id(true);
            $_SESSION['created_at'] = $now;
            $_SESSION['last_seen'] = $now;
            return;
        }

        $_SESSION['last_seen'] = $now;
    }

    public static function isAuthenticated(): bool
    {
        return isset($_SESSION['user_id']) && is_int($_SESSION['user_id']) && $_SESSION['user_id'] > 0;
    }

    public static function userId(): ?int
    {
        return self::isAuthenticated() ? (int) $_SESSION['user_id'] : null;
    }

    public static function username(): ?string
    {
        return self::isAuthenticated() && isset($_SESSION['username']) ? (string) $_SESSION['username'] : null;
    }

    /**
     * @return array{id: int, username: string}
     */
    public static function requireAuth(): array
    {
        if (!self::isAuthenticated()) {
            throw new ApiException(401, 'UNAUTHENTICATED', 'Authentication required.');
        }

        return [
            'id' => (int) $_SESSION['user_id'],
            'username' => (string) ($_SESSION['username'] ?? ''),
        ];
    }

    public static function loginUser(int $userId, string $username): void
    {
        // Wipe any residual pre-auth / 2FA setup session keys before elevating session
        $_SESSION = [];
        session_regenerate_id(true);
        $_SESSION['user_id'] = $userId;
        $_SESSION['username'] = $username;
        $_SESSION['created_at'] = time();
        $_SESSION['last_seen'] = time();
        Csrf::rotate();
    }

    public static function logout(): void
    {
        self::destroySessionData();

        if (session_status() === PHP_SESSION_ACTIVE) {
            $params = session_get_cookie_params();
            setcookie(
                session_name(),
                '',
                [
                    'expires' => time() - 42000,
                    'path' => $params['path'] ?: '/',
                    'domain' => $params['domain'] ?: '',
                    'secure' => (bool) $params['secure'],
                    'httponly' => (bool) $params['httponly'],
                    'samesite' => $params['samesite'] ?: 'Strict',
                ]
            );
            session_destroy();
        }
    }

    private static function destroySessionData(): void
    {
        $_SESSION = [];
    }

    /**
     * @return array{memory_cost: int, time_cost: int, threads: int}
     */
    private static function argonOptions(): array
    {
        return [
            'memory_cost' => max(16384, Env::getInt('ARGON2_MEMORY_COST', 19456)),
            'time_cost' => max(2, Env::getInt('ARGON2_TIME_COST', 3)),
            'threads' => max(1, Env::getInt('ARGON2_THREADS', 1)),
        ];
    }

    public static function hashPassword(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID, self::argonOptions());
    }

    public static function verifyPassword(string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }

    public static function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, PASSWORD_ARGON2ID, self::argonOptions());
    }

    /**
     * Run a single Argon2id verification against a precomputed dummy hash so unknown usernames
     * take the exact same time as an existing username with a wrong password.
     */
    public static function verifyDummyPassword(string $password): void
    {
        password_verify($password, self::DUMMY_ARGON2ID_HASH);
    }

    public static function clientIp(): string
    {
        if (Env::getBool('TRUST_PROXY_HEADERS', false)) {
            // Take the RIGHTMOST valid IP appended by our reverse proxy (prevents client-controlled leftmost XFF spoofing)
            $forwarded = (string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '');
            if ($forwarded !== '') {
                $parts = array_reverse(array_map('trim', explode(',', $forwarded)));
                foreach ($parts as $candidate) {
                    if (filter_var($candidate, FILTER_VALIDATE_IP) !== false) {
                        return $candidate;
                    }
                }
            }
        }

        $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');
        return filter_var($remote, FILTER_VALIDATE_IP) !== false ? $remote : '0.0.0.0';
    }

    /**
     * Inode-friendly (fixed 16-shard) flock-protected sliding window rate limiter.
     *
     * @return array{allowed: bool, remaining: int, retry_after: int}
     */
    public static function checkRateLimit(
        string $bucket,
        string $identifier,
        int $maxAttempts,
        int $windowSeconds,
        bool $recordHit = false
    ): array {
        $dir = Env::rateLimitPath();
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }

        $key = hash('sha256', $bucket . ':' . $identifier);
        $shard = hexdec(substr($key, 0, 1)) % self::RATE_LIMIT_SHARDS;
        $file = $dir . DIRECTORY_SEPARATOR . sprintf('rl_%x.json', $shard);

        $fp = fopen($file, 'c+');
        if ($fp === false) {
            // Fail open only if filesystem is unexpectedly unavailable, while logging elsewhere
            return ['allowed' => true, 'remaining' => $maxAttempts, 'retry_after' => 0];
        }

        try {
            if (!flock($fp, LOCK_EX)) {
                return ['allowed' => true, 'remaining' => $maxAttempts, 'retry_after' => 0];
            }

            $now = time();
            $data = self::readShardData($fp);
            $data = self::pruneShard($data, $now);

            $entry = $data[$key] ?? ['window' => $windowSeconds, 'hits' => []];
            $cutoff = $now - $windowSeconds;
            $hits = array_values(array_filter(
                is_array($entry['hits'] ?? null) ? $entry['hits'] : [],
                static fn (mixed $ts): bool => is_int($ts) && $ts > $cutoff
            ));

            $count = count($hits);
            if ($count >= $maxAttempts) {
                $oldest = $hits[0] ?? $now;
                $retryAfter = max(1, ($oldest + $windowSeconds) - $now);
                return [
                    'allowed' => false,
                    'remaining' => 0,
                    'retry_after' => $retryAfter,
                ];
            }

            if ($recordHit) {
                $hits[] = $now;
                $data[$key] = [
                    'window' => $windowSeconds,
                    'hits' => $hits,
                ];
                self::writeShardData($fp, $data);
                $count++;
            }

            return [
                'allowed' => true,
                'remaining' => max(0, $maxAttempts - $count),
                'retry_after' => 0,
            ];
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
    }

    public static function recordRateLimitHit(string $bucket, string $identifier, int $maxAttempts, int $windowSeconds): void
    {
        self::checkRateLimit($bucket, $identifier, $maxAttempts, $windowSeconds, true);
    }

    public static function clearRateLimit(string $bucket, string $identifier): void
    {
        $dir = Env::rateLimitPath();
        $key = hash('sha256', $bucket . ':' . $identifier);
        $shard = hexdec(substr($key, 0, 1)) % self::RATE_LIMIT_SHARDS;
        $file = $dir . DIRECTORY_SEPARATOR . sprintf('rl_%x.json', $shard);

        if (!is_file($file)) {
            return;
        }

        $fp = fopen($file, 'c+');
        if ($fp === false) {
            return;
        }

        try {
            if (!flock($fp, LOCK_EX)) {
                return;
            }
            $data = self::readShardData($fp);
            if (isset($data[$key])) {
                unset($data[$key]);
                self::writeShardData($fp, $data);
            }
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
    }

    /**
     * @param resource $fp
     * @return array<string, array{window: int, hits: list<int>}>
     */
    private static function readShardData($fp): array
    {
        rewind($fp);
        $raw = stream_get_contents($fp);
        if (!is_string($raw) || trim($raw) === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param resource $fp
     * @param array<string, array{window: int, hits: list<int>}> $data
     */
    private static function writeShardData($fp, array $data): void
    {
        rewind($fp);
        ftruncate($fp, 0);
        fwrite($fp, json_encode($data, JSON_UNESCAPED_SLASHES) ?: '{}');
        fflush($fp);
    }

    /**
     * @param array<string, array{window: int, hits: list<int>}> $data
     * @return array<string, array{window: int, hits: list<int>}>
     */
    private static function pruneShard(array $data, int $now): array
    {
        foreach ($data as $k => $entry) {
            $window = isset($entry['window']) && is_int($entry['window']) ? $entry['window'] : 900;
            $cutoff = $now - $window;
            $hits = array_values(array_filter(
                is_array($entry['hits'] ?? null) ? $entry['hits'] : [],
                static fn (mixed $ts): bool => is_int($ts) && $ts > $cutoff
            ));
            if ($hits === []) {
                unset($data[$k]);
            } else {
                $data[$k] = ['window' => $window, 'hits' => $hits];
            }
        }
        return $data;
    }
}
