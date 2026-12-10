<?php

declare(strict_types=1);

namespace VaultX\Security;

use RuntimeException;
use VaultX\Config\Env;

/**
 * Pure-PHP RFC 6238 TOTP (Time-Based One-Time Password) & RFC 4648 Base32 Engine.
 * Fully compatible with Authy, Google Authenticator, 1Password, Bitwarden, and Ente Auth.
 * Includes AES-256-GCM at-rest encryption for stored TOTP secrets in MySQL.
 */
final class Totp
{
    public const int PERIOD = 30;
    public const int DIGITS = 6;
    public const int WINDOW = 1; // +/- 30 seconds clock skew tolerance
    private const string BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /**
     * Generate a 160-bit cryptographically random Base32 TOTP secret (32 chars).
     */
    public static function generateSecret(int $bytes = 20): string
    {
        return self::base32Encode(random_bytes($bytes));
    }

    /**
     * Build standard otpauth:// URI for Authy & Authenticator QR codes.
     */
    public static function buildOtpAuthUri(string $username, string $base32Secret, string $issuer = 'VaultX'): string
    {
        $label = rawurlencode($issuer) . ':' . rawurlencode($username);
        return sprintf(
            'otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d',
            $label,
            rawurlencode($base32Secret),
            rawurlencode($issuer),
            self::DIGITS,
            self::PERIOD
        );
    }

    /**
     * Compute a 6-digit RFC 6238 TOTP code for a given time step.
     */
    public static function codeForStep(string $base32Secret, int $timeStep): string
    {
        $secretRaw = self::base32Decode($base32Secret);
        if ($secretRaw === '') {
            throw new RuntimeException('Invalid Base32 TOTP secret.');
        }

        // 8-byte big-endian counter (RFC 4226 / RFC 6238)
        $counterBytes = pack('J', $timeStep);
        $hmac = hash_hmac('sha1', $counterBytes, $secretRaw, true);

        $offset = ord($hmac[19]) & 0x0F;
        $binary = (
            ((ord($hmac[$offset]) & 0x7F) << 24)
            | ((ord($hmac[$offset + 1]) & 0xFF) << 16)
            | ((ord($hmac[$offset + 2]) & 0xFF) << 8)
            | (ord($hmac[$offset + 3]) & 0xFF)
        );

        $otp = $binary % (10 ** self::DIGITS);
        return str_pad((string) $otp, self::DIGITS, '0', STR_PAD_LEFT);
    }

    /**
     * Verify a user-supplied 6-digit TOTP code with replay protection (lastAcceptedStep).
     *
     * @return int|null The matched time step if valid (must be persisted to block replays), or null if invalid.
     */
    public static function verify(string $base32Secret, string $code, int $lastAcceptedStep = 0, ?int $now = null): ?int
    {
        $clean = preg_replace('/[\s-]+/', '', trim($code)) ?? '';
        if (!preg_match('/^\d{6}$/', $clean)) {
            return null;
        }

        $ts = $now ?? time();
        $currentStep = intdiv($ts, self::PERIOD);

        for ($delta = -self::WINDOW; $delta <= self::WINDOW; $delta++) {
            $step = $currentStep + $delta;
            if ($step <= $lastAcceptedStep) {
                continue; // Replay protection: refuse any step already used or older
            }
            $expected = self::codeForStep($base32Secret, $step);
            if (hash_equals($expected, $clean)) {
                return $step;
            }
        }

        return null;
    }

    /**
     * Generate N human-readable high-entropy recovery codes (e.g., XXXX-XXXX-XXXX) and their Argon2id hashes.
     *
     * @return array{plain: list<string>, hashes: list<string>}
     */
    public static function generateRecoveryCodes(int $count = 8): array
    {
        $plain = [];
        $hashes = [];
        $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // Ambiguity-free characters (no 0/O/1/I)
        $maxIdx = strlen($alphabet) - 1;

        for ($i = 0; $i < $count; $i++) {
            $chunks = [];
            for ($c = 0; $c < 3; $c++) {
                $seg = '';
                for ($k = 0; $k < 4; $k++) {
                    $seg .= $alphabet[random_int(0, $maxIdx)];
                }
                $chunks[] = $seg;
            }
            $code = implode('-', $chunks);
            $plain[] = $code;
            $hashes[] = Auth::hashPassword(self::normalizeRecoveryCode($code));
        }

        return ['plain' => $plain, 'hashes' => $hashes];
    }

    public static function normalizeRecoveryCode(string $input): string
    {
        return strtoupper(preg_replace('/[^a-zA-Z0-9]/', '', trim($input)) ?? '');
    }

    /**
     * Encrypt a Base32 TOTP secret at rest using AES-256-GCM before storing in users.totp_secret.
     */
    public static function encryptSecretForStorage(string $base32Secret, string $serverKeyHex): string
    {
        $key = hash('sha256', 'VAULTX_TOTP_KEY_V1|' . $serverKeyHex, true);
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($base32Secret, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, 'VAULTX_TOTP_V1', 16);
        if ($cipher === false || strlen($tag) !== 16) {
            throw new RuntimeException('Failed to encrypt TOTP secret.');
        }
        return 'VXT1' . $iv . $tag . $cipher;
    }

    /**
     * Decrypt stored users.totp_secret binary payload.
     */
    public static function decryptSecretFromStorage(string $stored, string $serverKeyHex): string
    {
        if (strlen($stored) <= 32 || substr($stored, 0, 4) !== 'VXT1') {
            throw new RuntimeException('Corrupt stored TOTP secret format.');
        }
        $key = hash('sha256', 'VAULTX_TOTP_KEY_V1|' . $serverKeyHex, true);
        $iv = substr($stored, 4, 12);
        $tag = substr($stored, 16, 16);
        $cipher = substr($stored, 32);

        $plain = openssl_decrypt($cipher, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, 'VAULTX_TOTP_V1');
        if ($plain === false) {
            throw new RuntimeException('Failed to decrypt stored TOTP secret.');
        }
        return $plain;
    }

    public static function base32Encode(string $raw): string
    {
        $len = strlen($raw);
        if ($len === 0) {
            return '';
        }

        $out = '';
        $buffer = 0;
        $bitsLeft = 0;

        for ($i = 0; $i < $len; $i++) {
            $buffer = ($buffer << 8) | ord($raw[$i]);
            $bitsLeft += 8;
            while ($bitsLeft >= 5) {
                $bitsLeft -= 5;
                $out .= self::BASE32_ALPHABET[($buffer >> $bitsLeft) & 0x1F];
            }
        }

        if ($bitsLeft > 0) {
            $out .= self::BASE32_ALPHABET[($buffer << (5 - $bitsLeft)) & 0x1F];
        }

        return $out;
    }

    public static function base32Decode(string $encoded): string
    {
        $clean = strtoupper(preg_replace('/[\s=-]+/', '', $encoded) ?? '');
        if ($clean === '') {
            return '';
        }

        $out = '';
        $buffer = 0;
        $bitsLeft = 0;
        $len = strlen($clean);

        for ($i = 0; $i < $len; $i++) {
            $val = strpos(self::BASE32_ALPHABET, $clean[$i]);
            if ($val === false) {
                throw new RuntimeException('Invalid character in Base32 string.');
            }
            $buffer = ($buffer << 5) | $val;
            $bitsLeft += 5;
            if ($bitsLeft >= 8) {
                $bitsLeft -= 8;
                $out .= chr(($buffer >> $bitsLeft) & 0xFF);
            }
        }

        return $out;
    }
}
