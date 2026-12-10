<?php

declare(strict_types=1);

namespace VaultX\Controllers;

use PDO;
use PDOException;
use VaultX\Config\Env;
use VaultX\Database\Connection;
use VaultX\Http\ApiException;
use VaultX\Http\Http;
use VaultX\Security\Auth;
use VaultX\Security\Csrf;
use VaultX\Security\Totp;
use VaultX\Support\Uuid;

final class AuthController
{
    private const string USERNAME_REGEX = '/^[a-zA-Z0-9._-]{3,64}$/';
    private const int PENDING_2FA_TTL = 300; // 5 minutes to complete Authy 2FA step
    private const int SETUP_2FA_TTL = 600;   // 10 minutes to finish scanning QR code

    /**
     * GET /api/auth/session
     */
    public function session(): never
    {
        $userData = null;
        $userId = Auth::userId();

        if ($userId !== null) {
            $userRow = $this->findUserById($userId);
            if ($userRow !== null) {
                $userData = $this->formatUserPayload($userRow);
            } else {
                Auth::logout();
                Auth::startSession();
            }
        }

        $pending2fa = $this->hasValidPending2fa();

        Http::json([
            'authenticated' => $userData !== null,
            'requires_2fa' => $userData === null && $pending2fa,
            'csrf_token' => Csrf::token(),
            'allow_registration' => Env::getBool('ALLOW_REGISTRATION', false),
            'kdf_min_iterations' => Env::MIN_KDF_ITERATIONS,
            'user' => $userData,
        ]);
    }

    /**
     * POST /api/auth/login
     */
    public function login(): never
    {
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $username = is_string($body['username'] ?? null) ? trim($body['username']) : '';
        $password = is_string($body['password'] ?? null) ? $body['password'] : '';

        if ($username === '' || $password === '' || strlen($password) > 1024) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'Username and password are required.');
        }

        $ip = Auth::clientIp();
        $maxAttempts = max(3, Env::getInt('RATE_LIMIT_LOGIN_MAX', 5));
        $windowSec = max(60, Env::getInt('RATE_LIMIT_WINDOW_SEC', 900));
        $lowerUser = strtolower($username);
        $acctKey = $ip . '|' . $lowerUser;

        // Triple-layer atomic rate limiting (recorded BEFORE Argon2id to block concurrent race bursts):
        // 1) per IP, 2) per IP+username, 3) IP-independent per username (blocks distributed/IPv6 brute-force)
        $ipLimit = Auth::checkRateLimit('login_ip', $ip, $maxAttempts * 3, $windowSec, true);
        if (!$ipLimit['allowed']) {
            throw new ApiException(
                429,
                'RATE_LIMITED',
                'Too many login attempts. Please wait before trying again.',
                ['retry_after' => $ipLimit['retry_after']]
            );
        }

        $acctLimit = Auth::checkRateLimit('login_acct', $acctKey, $maxAttempts, $windowSec, true);
        if (!$acctLimit['allowed']) {
            throw new ApiException(
                429,
                'RATE_LIMITED',
                'Too many login attempts for this account. Please wait before trying again.',
                ['retry_after' => $acctLimit['retry_after']]
            );
        }

        $globalUserLimit = Auth::checkRateLimit('login_user_global', $lowerUser, $maxAttempts * 2, $windowSec, true);
        if (!$globalUserLimit['allowed']) {
            throw new ApiException(
                429,
                'RATE_LIMITED',
                'Account temporarily rate-limited due to repeated login attempts.',
                ['retry_after' => $globalUserLimit['retry_after']]
            );
        }

        $pdo = Connection::get();
        $stmt = $pdo->prepare(
            'SELECT id, username, auth_hash, kdf_salt, kdf_iterations, key_check_enc, key_check_iv, ' .
            '       totp_enabled, totp_recovery_hashes, created_at ' .
            'FROM users WHERE username = :username LIMIT 1'
        );
        $stmt->execute([':username' => $username]);
        $user = $stmt->fetch();

        if ($user === false) {
            Auth::verifyDummyPassword($password);
            throw new ApiException(401, 'INVALID_CREDENTIALS', 'Invalid username or password.');
        }

        if (!Auth::verifyPassword($password, (string) $user['auth_hash'])) {
            throw new ApiException(401, 'INVALID_CREDENTIALS', 'Invalid username or password.');
        }

        if (Auth::needsRehash((string) $user['auth_hash'])) {
            $newHash = Auth::hashPassword($password);
            $upd = $pdo->prepare('UPDATE users SET auth_hash = :hash WHERE id = :id');
            $upd->execute([':hash' => $newHash, ':id' => (int) $user['id']]);
        }

        Auth::clearRateLimit('login_acct', $acctKey);
        Auth::clearRateLimit('login_user_global', $lowerUser);

        // If Authy / TOTP 2FA is enabled, hold a short-lived unauthenticated challenge in session
        if ((int) ($user['totp_enabled'] ?? 0) === 1) {
            session_regenerate_id(true);
            unset($_SESSION['user_id'], $_SESSION['username']);
            $_SESSION['pending_2fa_user_id'] = (int) $user['id'];
            $_SESSION['pending_2fa_exp'] = time() + self::PENDING_2FA_TTL;

            Http::json([
                'authenticated' => false,
                'requires_2fa' => true,
                'csrf_token' => Csrf::rotate(),
            ]);
        }

        Auth::loginUser((int) $user['id'], (string) $user['username']);

        Http::json([
            'authenticated' => true,
            'requires_2fa' => false,
            'csrf_token' => Csrf::token(),
            'user' => $this->formatUserPayload($user),
        ]);
    }

    /**
     * POST /api/auth/2fa/verify
     * Completes second-factor Authy/TOTP or one-time recovery code verification during login.
     */
    public function verify2fa(): never
    {
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        if (!$this->hasValidPending2fa()) {
            throw new ApiException(401, 'NO_PENDING_2FA', '2FA session expired. Please sign in again.');
        }

        $pendingUserId = (int) $_SESSION['pending_2fa_user_id'];
        $code = is_string($body['code'] ?? null) ? trim($body['code']) : '';
        if ($code === '' || strlen($code) > 64) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'Verification code is required.');
        }

        $ip = Auth::clientIp();
        $windowSec = max(60, Env::getInt('RATE_LIMIT_WINDOW_SEC', 900));

        // Atomic pre-verification rate limits (both IP-scoped and IP-independent per user)
        $ipLimit = Auth::checkRateLimit('totp_verify_ip', $ip . '|' . $pendingUserId, 6, $windowSec, true);
        if (!$ipLimit['allowed']) {
            throw new ApiException(
                429,
                'RATE_LIMITED',
                'Too many failed 2FA attempts. Please wait before trying again.',
                ['retry_after' => $ipLimit['retry_after']]
            );
        }
        $userLimit = Auth::checkRateLimit('totp_verify_user', (string) $pendingUserId, 8, $windowSec, true);
        if (!$userLimit['allowed']) {
            throw new ApiException(
                429,
                'RATE_LIMITED',
                'Too many 2FA attempts on this account. Please wait before trying again.',
                ['retry_after' => $userLimit['retry_after']]
            );
        }

        $verifiedUser = Connection::transaction(function (PDO $pdo) use ($pendingUserId, $code): array {
            $stmt = $pdo->prepare(
                'SELECT id, username, kdf_salt, kdf_iterations, key_check_enc, key_check_iv, ' .
                '       totp_secret, totp_enabled, totp_last_step, totp_recovery_hashes, created_at ' .
                'FROM users WHERE id = :id LIMIT 1 FOR UPDATE'
            );
            $stmt->execute([':id' => $pendingUserId]);
            $user = $stmt->fetch();

            if ($user === false || (int) $user['totp_enabled'] !== 1 || $user['totp_secret'] === null) {
                throw new ApiException(401, 'INVALID_2FA_STATE', '2FA verification failed.');
            }

            $method = $this->verifyTotpOrRecoveryInTx($pdo, $user, $code);
            if ($method === null) {
                throw new ApiException(401, 'INVALID_2FA_CODE', 'Doğrulama kodu geçersiz veya süresi dolmuş.');
            }

            if ($method === 'recovery') {
                $re = $pdo->prepare('SELECT totp_recovery_hashes FROM users WHERE id = :id');
                $re->execute([':id' => $pendingUserId]);
                $user['totp_recovery_hashes'] = $re->fetchColumn();
            }

            return $user;
        });

        Auth::clearRateLimit('totp_verify_ip', $ip . '|' . $pendingUserId);
        Auth::clearRateLimit('totp_verify_user', (string) $pendingUserId);
        unset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_exp']);
        Auth::loginUser((int) $verifiedUser['id'], (string) $verifiedUser['username']);

        Http::json([
            'authenticated' => true,
            'requires_2fa' => false,
            'csrf_token' => Csrf::token(),
            'user' => $this->formatUserPayload($verifiedUser),
        ]);
    }

    /**
     * POST /api/auth/2fa/setup
     * Generates a fresh RFC 6238 secret and Authy-compatible otpauth:// URI.
     * Refuses if 2FA is already enabled (prevents silent TOTP takeover without existing 2FA device!).
     */
    public function setup2fa(): never
    {
        $auth = Auth::requireAuth();
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $existing = $this->findUserById($auth['id']);
        if ($existing === null) {
            throw new ApiException(404, 'USER_NOT_FOUND', 'User not found.');
        }
        if ((int) ($existing['totp_enabled'] ?? 0) === 1) {
            throw new ApiException(
                409,
                '2FA_ALREADY_ENABLED',
                '2FA zaten aktif. Değiştirmek için önce mevcut Authy kodunuzla kapatmalısınız.'
            );
        }

        $secret = Totp::generateSecret(20); // 160-bit Base32 (32 chars)
        $uri = Totp::buildOtpAuthUri($auth['username'], $secret, 'VaultX');

        $_SESSION['totp_setup_secret'] = $secret;
        $_SESSION['totp_setup_exp'] = time() + self::SETUP_2FA_TTL;

        Http::json([
            'secret' => $secret,
            'otpauth_uri' => $uri,
            'issuer' => 'VaultX',
            'digits' => Totp::DIGITS,
            'period' => Totp::PERIOD,
        ]);
    }

    /**
     * POST /api/auth/2fa/enable
     * Rate-limited; verifies password & totp_enabled===0 BEFORE generating 8 Argon2id recovery codes.
     */
    public function enable2fa(): never
    {
        $auth = Auth::requireAuth();
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $windowSec = max(60, Env::getInt('RATE_LIMIT_WINDOW_SEC', 900));
        $limit = Auth::checkRateLimit('totp_enable', (string) $auth['id'], 5, $windowSec, true);
        if (!$limit['allowed']) {
            throw new ApiException(
                429,
                'RATE_LIMITED',
                'Too many 2FA activation attempts.',
                ['retry_after' => $limit['retry_after']]
            );
        }

        $pendingSecret = $_SESSION['totp_setup_secret'] ?? null;
        $pendingExp = (int) ($_SESSION['totp_setup_exp'] ?? 0);
        if (!is_string($pendingSecret) || $pendingSecret === '' || $pendingExp < time()) {
            throw new ApiException(409, 'SETUP_EXPIRED', '2FA kurulum oturumu süresi doldu. Lütfen yeni QR kod üretin.');
        }

        $password = is_string($body['password'] ?? null) ? $body['password'] : '';
        $code = is_string($body['code'] ?? null) ? trim($body['code']) : '';

        $matchedStep = Totp::verify($pendingSecret, $code, 0);
        if ($matchedStep === null) {
            throw new ApiException(422, 'INVALID_2FA_CODE', 'Authy / Authenticator 6 haneli kodu hatalı. Saat senkronizasyonunu kontrol edin.');
        }

        // Verify password & ensure 2FA is NOT already active BEFORE heavy 8x Argon2id recovery code hashing!
        $pdo = Connection::get();
        $preStmt = $pdo->prepare('SELECT auth_hash, totp_enabled FROM users WHERE id = :id LIMIT 1');
        $preStmt->execute([':id' => $auth['id']]);
        $preRow = $preStmt->fetch();

        if ($preRow === false || !Auth::verifyPassword($password, (string) $preRow['auth_hash'])) {
            throw new ApiException(401, 'INVALID_CREDENTIALS', 'Hesap giriş parolası hatalı.');
        }
        if ((int) $preRow['totp_enabled'] === 1) {
            throw new ApiException(409, '2FA_ALREADY_ENABLED', '2FA zaten aktif.');
        }

        $recovery = Totp::generateRecoveryCodes(8);
        $serverKey = self::getOrCreateTotpStorageKey();
        $encSecret = Totp::encryptSecretForStorage($pendingSecret, $serverKey);
        $recoveryJson = json_encode($recovery['hashes'], JSON_THROW_ON_ERROR);

        Connection::transaction(static function (PDO $tx) use ($auth, $encSecret, $matchedStep, $recoveryJson): void {
            $lock = $tx->prepare('SELECT totp_enabled FROM users WHERE id = :id LIMIT 1 FOR UPDATE');
            $lock->execute([':id' => $auth['id']]);
            $locked = $lock->fetch();
            if ($locked === false || (int) $locked['totp_enabled'] === 1) {
                throw new ApiException(409, '2FA_ALREADY_ENABLED', '2FA zaten aktif.');
            }

            $upd = $tx->prepare(
                'UPDATE users ' .
                'SET totp_secret = :sec, totp_enabled = 1, totp_last_step = :step, totp_recovery_hashes = :rec ' .
                'WHERE id = :id'
            );
            $upd->bindValue(':sec', $encSecret, PDO::PARAM_LOB);
            $upd->bindValue(':step', $matchedStep, PDO::PARAM_INT);
            $upd->bindValue(':rec', $recoveryJson, PDO::PARAM_STR);
            $upd->bindValue(':id', $auth['id'], PDO::PARAM_INT);
            $upd->execute();
        });

        Auth::clearRateLimit('totp_enable', (string) $auth['id']);
        unset($_SESSION['totp_setup_secret'], $_SESSION['totp_setup_exp']);
        $userRow = $this->findUserById($auth['id']);

        Http::json([
            'ok' => true,
            'recovery_codes' => $recovery['plain'],
            'user' => $userRow !== null ? $this->formatUserPayload($userRow) : null,
        ]);
    }

    /**
     * POST /api/auth/2fa/disable
     * Rate-limited; disables 2FA after confirming current login password AND a valid TOTP/recovery code.
     */
    public function disable2fa(): never
    {
        $auth = Auth::requireAuth();
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $windowSec = max(60, Env::getInt('RATE_LIMIT_WINDOW_SEC', 900));
        $limit = Auth::checkRateLimit('totp_disable', (string) $auth['id'], 5, $windowSec, true);
        if (!$limit['allowed']) {
            throw new ApiException(
                429,
                'RATE_LIMITED',
                'Too many 2FA disable attempts.',
                ['retry_after' => $limit['retry_after']]
            );
        }

        $password = is_string($body['password'] ?? null) ? $body['password'] : '';
        $code = is_string($body['code'] ?? null) ? trim($body['code']) : '';

        Connection::transaction(function (PDO $pdo) use ($auth, $password, $code): void {
            $stmt = $pdo->prepare(
                'SELECT id, auth_hash, totp_secret, totp_enabled, totp_last_step, totp_recovery_hashes ' .
                'FROM users WHERE id = :id LIMIT 1 FOR UPDATE'
            );
            $stmt->execute([':id' => $auth['id']]);
            $user = $stmt->fetch();

            if ($user === false || (int) $user['totp_enabled'] !== 1) {
                throw new ApiException(409, '2FA_NOT_ENABLED', '2FA zaten kapalı.');
            }
            if (
                !Auth::verifyPassword($password, (string) $user['auth_hash'])
                || $this->verifyTotpOrRecoveryInTx($pdo, $user, $code) === null
            ) {
                throw new ApiException(401, 'INVALID_CREDENTIALS', 'Hesap parolası veya 2FA doğrulama kodu geçersiz.');
            }

            $upd = $pdo->prepare(
                'UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_last_step = 0, totp_recovery_hashes = NULL WHERE id = :id'
            );
            $upd->execute([':id' => $auth['id']]);
        });

        Auth::clearRateLimit('totp_disable', (string) $auth['id']);
        $userRow = $this->findUserById($auth['id']);
        Http::json([
            'ok' => true,
            'user' => $userRow !== null ? $this->formatUserPayload($userRow) : null,
        ]);
    }

    /**
     * POST /api/auth/register
     */
    public function register(): never
    {
        if (!Env::getBool('ALLOW_REGISTRATION', false)) {
            throw new ApiException(403, 'REGISTRATION_DISABLED', 'Public registration is disabled on this server.');
        }

        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $ip = Auth::clientIp();
        $windowSec = max(60, Env::getInt('RATE_LIMIT_WINDOW_SEC', 900));
        $limit = Auth::checkRateLimit('register_ip', $ip, 5, $windowSec, true);
        if (!$limit['allowed']) {
            throw new ApiException(
                429,
                'RATE_LIMITED',
                'Too many registration attempts.',
                ['retry_after' => $limit['retry_after']]
            );
        }

        $username = is_string($body['username'] ?? null) ? trim($body['username']) : '';
        $password = is_string($body['password'] ?? null) ? $body['password'] : '';

        if (!preg_match(self::USERNAME_REGEX, $username)) {
            throw new ApiException(
                422,
                'VALIDATION_ERROR',
                'Username must be 3-64 characters using letters, numbers, dots, underscores, or hyphens.'
            );
        }
        if (strlen($password) < 10 || strlen($password) > 1024) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'Password must be between 10 and 1024 characters.');
        }

        $kdfSalt = Http::decodeBase64Strict($body['kdf_salt'] ?? null, 'kdf_salt', 32, 32);
        $kdfIterations = filter_var($body['kdf_iterations'] ?? null, FILTER_VALIDATE_INT);
        if ($kdfIterations === false || $kdfIterations < Env::MIN_KDF_ITERATIONS || $kdfIterations > Env::MAX_KDF_ITERATIONS) {
            throw new ApiException(
                422,
                'VALIDATION_ERROR',
                sprintf('kdf_iterations must be between %d and %d.', Env::MIN_KDF_ITERATIONS, Env::MAX_KDF_ITERATIONS)
            );
        }

        $keyCheckEnc = Http::decodeBase64Strict($body['key_check_enc'] ?? null, 'key_check_enc', 16, 128);
        $keyCheckIv = Http::decodeBase64Strict($body['key_check_iv'] ?? null, 'key_check_iv', 12, 12);

        $authHash = Auth::hashPassword($password);

        try {
            $userId = Connection::transaction(static function (PDO $pdo) use (
                $username,
                $authHash,
                $kdfSalt,
                $kdfIterations,
                $keyCheckEnc,
                $keyCheckIv
            ): int {
                $stmt = $pdo->prepare(
                    'INSERT INTO users (username, auth_hash, kdf_salt, kdf_iterations, key_check_enc, key_check_iv) ' .
                    'VALUES (:username, :auth_hash, :kdf_salt, :kdf_iterations, :key_check_enc, :key_check_iv)'
                );
                $stmt->bindValue(':username', $username, PDO::PARAM_STR);
                $stmt->bindValue(':auth_hash', $authHash, PDO::PARAM_STR);
                $stmt->bindValue(':kdf_salt', $kdfSalt, PDO::PARAM_LOB);
                $stmt->bindValue(':kdf_iterations', $kdfIterations, PDO::PARAM_INT);
                $stmt->bindValue(':key_check_enc', $keyCheckEnc, PDO::PARAM_LOB);
                $stmt->bindValue(':key_check_iv', $keyCheckIv, PDO::PARAM_LOB);
                $stmt->execute();

                return (int) $pdo->lastInsertId();
            });
        } catch (PDOException $e) {
            if ((int) ($e->errorInfo[1] ?? 0) === 1062) {
                throw new ApiException(409, 'USERNAME_TAKEN', 'Username is already registered.');
            }
            throw $e;
        }

        Auth::loginUser($userId, $username);
        $userRow = $this->findUserById($userId);

        Http::json([
            'authenticated' => true,
            'csrf_token' => Csrf::token(),
            'user' => $userRow !== null ? $this->formatUserPayload($userRow) : null,
        ], 201);
    }

    /**
     * POST /api/auth/vault-init
     */
    public function vaultInit(): never
    {
        $auth = Auth::requireAuth();
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $keyCheckEnc = Http::decodeBase64Strict($body['key_check_enc'] ?? null, 'key_check_enc', 16, 128);
        $keyCheckIv = Http::decodeBase64Strict($body['key_check_iv'] ?? null, 'key_check_iv', 12, 12);

        $optionalSalt = null;
        if (isset($body['kdf_salt']) && $body['kdf_salt'] !== '') {
            $optionalSalt = Http::decodeBase64Strict($body['kdf_salt'], 'kdf_salt', 32, 32);
        }

        $optionalIterations = null;
        if (isset($body['kdf_iterations'])) {
            $iter = filter_var($body['kdf_iterations'], FILTER_VALIDATE_INT);
            if ($iter === false || $iter < Env::MIN_KDF_ITERATIONS || $iter > Env::MAX_KDF_ITERATIONS) {
                throw new ApiException(
                    422,
                    'VALIDATION_ERROR',
                    sprintf('kdf_iterations must be between %d and %d.', Env::MIN_KDF_ITERATIONS, Env::MAX_KDF_ITERATIONS)
                );
            }
            $optionalIterations = (int) $iter;
        }

        Connection::transaction(static function (PDO $pdo) use (
            $auth,
            $keyCheckEnc,
            $keyCheckIv,
            $optionalSalt,
            $optionalIterations
        ): void {
            $sel = $pdo->prepare(
                'SELECT key_check_enc, kdf_salt, kdf_iterations FROM users WHERE id = :id FOR UPDATE'
            );
            $sel->execute([':id' => $auth['id']]);
            $row = $sel->fetch();

            if ($row === false) {
                throw new ApiException(404, 'USER_NOT_FOUND', 'Authenticated user record no longer exists.');
            }
            if (strlen((string) $row['key_check_enc']) > 0) {
                throw new ApiException(409, 'VAULT_ALREADY_INITIALIZED', 'Vault key verification token is already initialized.');
            }

            $saltToSave = $optionalSalt ?? (string) $row['kdf_salt'];
            $iterToSave = $optionalIterations ?? (int) $row['kdf_iterations'];

            $upd = $pdo->prepare(
                'UPDATE users SET kdf_salt = :salt, kdf_iterations = :iter, key_check_enc = :enc, key_check_iv = :iv WHERE id = :id'
            );
            $upd->bindValue(':salt', $saltToSave, PDO::PARAM_LOB);
            $upd->bindValue(':iter', $iterToSave, PDO::PARAM_INT);
            $upd->bindValue(':enc', $keyCheckEnc, PDO::PARAM_LOB);
            $upd->bindValue(':iv', $keyCheckIv, PDO::PARAM_LOB);
            $upd->bindValue(':id', $auth['id'], PDO::PARAM_INT);
            $upd->execute();
        });

        $userRow = $this->findUserById($auth['id']);
        Http::json([
            'ok' => true,
            'user' => $userRow !== null ? $this->formatUserPayload($userRow) : null,
        ]);
    }

    /**
     * POST /api/auth/vault-rotate
     * Atomically rotates the user's Zero-Knowledge Master Passphrase (KEK) by replacing kdf_salt,
     * key_check_enc/iv, and every wrapped_dek across all non-shredded nodes in one ACID transaction.
     * Zero .vpack chunks need re-encryption!
     */
    public function vaultRotate(): never
    {
        $auth = Auth::requireAuth();
        $body = Http::jsonBody(8 * 1024 * 1024); // Up to 8 MB for vaults with thousands of nodes
        Csrf::verifyOrFail($body);

        $windowSec = max(60, Env::getInt('RATE_LIMIT_WINDOW_SEC', 900));
        $limit = Auth::checkRateLimit('vault_rotate', (string) $auth['id'], 5, $windowSec, true);
        if (!$limit['allowed']) {
            throw new ApiException(
                429,
                'RATE_LIMITED',
                'Too many vault rotation attempts.',
                ['retry_after' => $limit['retry_after']]
            );
        }

        $loginPassword = is_string($body['login_password'] ?? null) ? $body['login_password'] : '';
        $newSalt = Http::decodeBase64Strict($body['kdf_salt'] ?? null, 'kdf_salt', 32, 32);
        $newIterations = filter_var($body['kdf_iterations'] ?? null, FILTER_VALIDATE_INT);
        if ($newIterations === false || $newIterations < Env::MIN_KDF_ITERATIONS || $newIterations > Env::MAX_KDF_ITERATIONS) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'Invalid kdf_iterations for rotation.');
        }
        $newKeyCheckEnc = Http::decodeBase64Strict($body['key_check_enc'] ?? null, 'key_check_enc', 16, 128);
        $newKeyCheckIv = Http::decodeBase64Strict($body['key_check_iv'] ?? null, 'key_check_iv', 12, 12);

        $rewrapped = $body['rewrapped_nodes'] ?? null;
        if (!is_array($rewrapped)) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'rewrapped_nodes must be an array.');
        }

        // Pre-validate all incoming re-wrapped node keys before locking DB
        /** @var array<string, string> $rewrappedMap hex(id) => raw wrapped_dek */
        $rewrappedMap = [];
        foreach ($rewrapped as $idx => $item) {
            if (!is_array($item)) {
                throw new ApiException(422, 'VALIDATION_ERROR', "Invalid rewrapped_nodes entry at index {$idx}.");
            }
            $idRaw = Uuid::fromString($item['id'] ?? null, "rewrapped_nodes[{$idx}].id");
            $wdekRaw = Http::decodeBase64Strict($item['wrapped_dek'] ?? null, "rewrapped_nodes[{$idx}].wrapped_dek", 16, 128);
            $rewrappedMap[bin2hex($idRaw)] = $wdekRaw;
        }

        $rotatedCount = Connection::transaction(static function (PDO $pdo) use (
            $auth,
            $loginPassword,
            $newSalt,
            $newIterations,
            $newKeyCheckEnc,
            $newKeyCheckIv,
            $rewrappedMap
        ): int {
            $uStmt = $pdo->prepare('SELECT auth_hash FROM users WHERE id = :id LIMIT 1 FOR UPDATE');
            $uStmt->execute([':id' => $auth['id']]);
            $uRow = $uStmt->fetch();
            if ($uRow === false || !Auth::verifyPassword($loginPassword, (string) $uRow['auth_hash'])) {
                throw new ApiException(401, 'INVALID_CREDENTIALS', 'Hesap giriş parolası hatalı.');
            }

            // Lock every node with a live wrapped_dek so no concurrent upload/create can slip through unrotated
            $nStmt = $pdo->prepare(
                'SELECT id FROM nodes ' .
                'WHERE user_id = :uid AND state IN (\'ACTIVE\', \'TRASH\', \'UPLOADING\') AND wrapped_dek IS NOT NULL ' .
                'FOR UPDATE'
            );
            $nStmt->execute([':uid' => $auth['id']]);
            $liveNodeIds = $nStmt->fetchAll(PDO::FETCH_COLUMN);

            if (count($liveNodeIds) !== count($rewrappedMap)) {
                throw new ApiException(
                    409,
                    'ROTATION_NODE_MISMATCH',
                    'Düğüm listesi güncel değil (yeni yükleme veya silme olmuş). Lütfen tekrar deneyin.'
                );
            }

            foreach ($liveNodeIds as $rawId) {
                $hex = bin2hex((string) $rawId);
                if (!isset($rewrappedMap[$hex])) {
                    throw new ApiException(
                        409,
                        'ROTATION_NODE_MISSING',
                        'Tüm düğümlerin yeniden sarılmış DEK anahtarları sağlanmalıdır.'
                    );
                }
            }

            $updNode = $pdo->prepare('UPDATE nodes SET wrapped_dek = :wdek WHERE id = :id AND user_id = :uid');
            foreach ($liveNodeIds as $rawId) {
                $idStr = (string) $rawId;
                $updNode->bindValue(':wdek', $rewrappedMap[bin2hex($idStr)], PDO::PARAM_LOB);
                $updNode->bindValue(':id', $idStr, PDO::PARAM_LOB);
                $updNode->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                $updNode->execute();
            }

            $updUser = $pdo->prepare(
                'UPDATE users SET kdf_salt = :salt, kdf_iterations = :iter, key_check_enc = :enc, key_check_iv = :iv WHERE id = :id'
            );
            $updUser->bindValue(':salt', $newSalt, PDO::PARAM_LOB);
            $updUser->bindValue(':iter', $newIterations, PDO::PARAM_INT);
            $updUser->bindValue(':enc', $newKeyCheckEnc, PDO::PARAM_LOB);
            $updUser->bindValue(':iv', $newKeyCheckIv, PDO::PARAM_LOB);
            $updUser->bindValue(':id', $auth['id'], PDO::PARAM_INT);
            $updUser->execute();

            return count($liveNodeIds);
        });

        $userRow = $this->findUserById($auth['id']);
        Http::json([
            'ok' => true,
            'rotated_nodes' => $rotatedCount,
            'user' => $userRow !== null ? $this->formatUserPayload($userRow) : null,
        ]);
    }

    /**
     * POST /api/auth/password
     */
    public function changePassword(): never
    {
        $auth = Auth::requireAuth();
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $windowSec = max(60, Env::getInt('RATE_LIMIT_WINDOW_SEC', 900));
        $limit = Auth::checkRateLimit('pwd_change', (string) $auth['id'], 5, $windowSec, true);
        if (!$limit['allowed']) {
            throw new ApiException(
                429,
                'RATE_LIMITED',
                'Too many password change attempts.',
                ['retry_after' => $limit['retry_after']]
            );
        }

        $current = is_string($body['current_password'] ?? null) ? $body['current_password'] : '';
        $next = is_string($body['new_password'] ?? null) ? $body['new_password'] : '';

        if ($current === '' || strlen($next) < 10 || strlen($next) > 1024) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'Current password and a new password (10-1024 chars) are required.');
        }

        $pdo = Connection::get();
        $stmt = $pdo->prepare('SELECT auth_hash FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $auth['id']]);
        $row = $stmt->fetch();

        if ($row === false || !Auth::verifyPassword($current, (string) $row['auth_hash'])) {
            throw new ApiException(401, 'INVALID_CREDENTIALS', 'Mevcut hesap parolası hatalı.');
        }

        $newHash = Auth::hashPassword($next);
        $upd = $pdo->prepare('UPDATE users SET auth_hash = :hash WHERE id = :id');
        $upd->execute([':hash' => $newHash, ':id' => $auth['id']]);

        session_regenerate_id(true);
        Http::json([
            'ok' => true,
            'csrf_token' => Csrf::rotate(),
        ]);
    }

    /**
     * POST /api/auth/logout
     */
    public function logout(): never
    {
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        Auth::logout();
        Auth::startSession();

        Http::json([
            'ok' => true,
            'csrf_token' => Csrf::rotate(),
        ]);
    }

    private function hasValidPending2fa(): bool
    {
        return isset($_SESSION['pending_2fa_user_id'], $_SESSION['pending_2fa_exp'])
            && is_int($_SESSION['pending_2fa_user_id'])
            && (int) $_SESSION['pending_2fa_exp'] >= time();
    }

    /**
     * Verify a 6-digit TOTP code (updating totp_last_step for replay protection) OR a one-time recovery code.
     *
     * @param array<string, mixed> $user Locked user row
     * @return 'totp'|'recovery'|null
     */
    private function verifyTotpOrRecoveryInTx(PDO $pdo, array $user, string $code): ?string
    {
        $serverKey = self::getOrCreateTotpStorageKey();
        $base32Secret = Totp::decryptSecretFromStorage((string) $user['totp_secret'], $serverKey);
        $lastStep = (int) ($user['totp_last_step'] ?? 0);

        $matchedStep = Totp::verify($base32Secret, $code, $lastStep);
        if ($matchedStep !== null) {
            $upd = $pdo->prepare('UPDATE users SET totp_last_step = :step WHERE id = :id');
            $upd->execute([':step' => $matchedStep, ':id' => (int) $user['id']]);
            return 'totp';
        }

        // Try one-time backup recovery codes
        $normalized = Totp::normalizeRecoveryCode($code);
        if (strlen($normalized) >= 8 && is_string($user['totp_recovery_hashes'] ?? null)) {
            $hashes = json_decode((string) $user['totp_recovery_hashes'], true);
            if (is_array($hashes)) {
                foreach ($hashes as $idx => $hash) {
                    if (is_string($hash) && Auth::verifyPassword($normalized, $hash)) {
                        array_splice($hashes, (int) $idx, 1);
                        $upd = $pdo->prepare('UPDATE users SET totp_recovery_hashes = :rec WHERE id = :id');
                        $upd->execute([
                            ':rec' => json_encode(array_values($hashes), JSON_THROW_ON_ERROR),
                            ':id' => (int) $user['id'],
                        ]);
                        return 'recovery';
                    }
                }
            }
        }

        return null;
    }

    private static function getOrCreateTotpStorageKey(): string
    {
        // Prefer out-of-DB key from .env (separates TOTP encryption key from MySQL dumps!)
        $envKey = Env::get('APP_TOTP_KEY');
        if ($envKey !== null && preg_match('/^[0-9a-fA-F]{64,}$/', $envKey) === 1) {
            return strtolower($envKey);
        }

        // Check existing DB fallback before atomic INSERT IGNORE
        $existing = Connection::getMetric('totp_at_rest_key_secret');
        if ($existing !== null && strlen($existing) >= 64) {
            return $existing;
        }

        $pdo = Connection::get();
        $candidate = bin2hex(random_bytes(32));
        $stmt = $pdo->prepare(
            'INSERT IGNORE INTO system_metrics (metric_key, metric_value, updated_at) ' .
            'VALUES (\'totp_at_rest_key_secret\', :val, UTC_TIMESTAMP())'
        );
        $stmt->execute([':val' => $candidate]);
        return (string) (Connection::getMetric('totp_at_rest_key_secret') ?? $candidate);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findUserById(int $id): ?array
    {
        $pdo = Connection::get();
        $stmt = $pdo->prepare(
            'SELECT id, username, kdf_salt, kdf_iterations, key_check_enc, key_check_iv, ' .
            '       totp_enabled, totp_recovery_hashes, created_at ' .
            'FROM users WHERE id = :id LIMIT 1'
        );
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch();
        return $row !== false ? $row : null;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function formatUserPayload(array $row): array
    {
        $keyCheckEnc = (string) $row['key_check_enc'];
        $initialized = strlen($keyCheckEnc) > 0;
        $totpEnabled = (int) ($row['totp_enabled'] ?? 0) === 1;

        $recoveryRemaining = 0;
        if ($totpEnabled && is_string($row['totp_recovery_hashes'] ?? null)) {
            $decoded = json_decode((string) $row['totp_recovery_hashes'], true);
            if (is_array($decoded)) {
                $recoveryRemaining = count($decoded);
            }
        }

        return [
            'id' => (int) $row['id'],
            'username' => (string) $row['username'],
            'kdf_salt' => base64_encode((string) $row['kdf_salt']),
            'kdf_iterations' => (int) $row['kdf_iterations'],
            'vault_initialized' => $initialized,
            'key_check_enc' => $initialized ? base64_encode($keyCheckEnc) : null,
            'key_check_iv' => $initialized ? base64_encode((string) $row['key_check_iv']) : null,
            'totp_enabled' => $totpEnabled,
            'recovery_codes_remaining' => $recoveryRemaining,
            'created_at' => (string) $row['created_at'],
        ];
    }
}
