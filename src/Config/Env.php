<?php

declare(strict_types=1);

namespace VaultX\Config;

use RuntimeException;

final class Env
{
    public const string FRAME_MAGIC = 'VPK1';
    public const string SLAB_HEADER_MAGIC = 'VPSL';
    public const int SLAB_HEADER_SIZE = 16;
    public const int FRAME_OVERHEAD = 57; // 4 + 1 + 4 + 16 + 12 + 16 + 4
    public const int STREAM_BUFFER_SIZE = 65536; // 64 KB
    public const int MIN_KDF_ITERATIONS = 600000;
    public const int MAX_KDF_ITERATIONS = 5000000;

    /** @var array<string, string> */
    private static array $values = [];
    private static bool $loaded = false;

    public static function load(?string $envFile = null, bool $force = false): void
    {
        if (self::$loaded && !$force) {
            return;
        }

        self::$values = [];
        $path = $envFile ?? self::projectRoot() . DIRECTORY_SEPARATOR . '.env';

        if (is_file($path) && is_readable($path)) {
            $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if ($lines !== false) {
                foreach ($lines as $index => $rawLine) {
                    $line = trim($rawLine);
                    if ($index === 0) {
                        // Strip UTF-8 BOM if present
                        $line = ltrim($line, "\xEF\xBB\xBF");
                    }
                    if ($line === '' || str_starts_with($line, '#')) {
                        continue;
                    }
                    if (str_starts_with($line, 'export ')) {
                        $line = trim(substr($line, 7));
                    }

                    $eqPos = strpos($line, '=');
                    if ($eqPos === false) {
                        continue;
                    }

                    $key = trim(substr($line, 0, $eqPos));
                    $value = trim(substr($line, $eqPos + 1));

                    if ($key === '') {
                        continue;
                    }

                    $value = self::parseValue($value);
                    self::$values[$key] = $value;
                }
            }
        }

        self::$loaded = true;
    }

    private static function parseValue(string $value): string
    {
        if ($value === '') {
            return '';
        }

        $first = $value[0];
        if ($first === '"' && str_ends_with($value, '"') && strlen($value) >= 2) {
            $inner = substr($value, 1, -1);
            return str_replace(['\\n', '\\r', '\\t', '\\"', '\\\\'], ["\n", "\r", "\t", '"', '\\'], $inner);
        }

        if ($first === "'" && str_ends_with($value, "'") && strlen($value) >= 2) {
            return substr($value, 1, -1);
        }

        // Strip inline comments on unquoted values
        $commentPos = strpos($value, ' #');
        if ($commentPos !== false) {
            $value = rtrim(substr($value, 0, $commentPos));
        }

        return $value;
    }

    public static function get(string $key, ?string $default = null): ?string
    {
        $envVal = getenv($key);
        if ($envVal !== false) {
            return $envVal;
        }
        if (array_key_exists($key, $_ENV)) {
            return (string) $_ENV[$key];
        }
        if (array_key_exists($key, self::$values)) {
            return self::$values[$key];
        }
        return $default;
    }

    public static function require(string $key): string
    {
        $val = self::get($key);
        if ($val === null || $val === '') {
            throw new RuntimeException("Required environment variable is missing: {$key}");
        }
        return $val;
    }

    public static function getInt(string $key, int $default): int
    {
        $val = self::get($key);
        if ($val === null || $val === '' || filter_var($val, FILTER_VALIDATE_INT) === false) {
            return $default;
        }
        return (int) $val;
    }

    public static function getFloat(string $key, float $default): float
    {
        $val = self::get($key);
        if ($val === null || $val === '' || !is_numeric($val)) {
            return $default;
        }
        return (float) $val;
    }

    public static function getBool(string $key, bool $default): bool
    {
        $val = self::get($key);
        if ($val === null || $val === '') {
            return $default;
        }
        return match (strtolower(trim($val))) {
            '1', 'true', 'yes', 'on' => true,
            '0', 'false', 'no', 'off' => false,
            default => $default,
        };
    }

    public static function projectRoot(): string
    {
        return defined('VAULTX_ROOT') ? VAULTX_ROOT : dirname(__DIR__, 2);
    }

    public static function storagePath(string $subpath = ''): string
    {
        $configured = self::get('STORAGE_PATH', 'storage') ?? 'storage';
        $isAbsolute = str_starts_with($configured, '/')
            || str_starts_with($configured, '\\')
            || (strlen($configured) >= 3 && ctype_alpha($configured[0]) && $configured[1] === ':');

        $base = $isAbsolute
            ? rtrim($configured, '/\\')
            : self::projectRoot() . DIRECTORY_SEPARATOR . trim($configured, '/\\');

        if ($subpath === '') {
            return $base;
        }

        return $base . DIRECTORY_SEPARATOR . str_replace(['/', '\\'], DIRECTORY_SEPARATOR, ltrim($subpath, '/\\'));
    }

    public static function slabsPath(): string
    {
        return self::storagePath('slabs');
    }

    public static function logsPath(): string
    {
        return self::storagePath('logs');
    }

    public static function rateLimitPath(): string
    {
        return self::storagePath('ratelimit');
    }

    public static function chunkSizeBytes(): int
    {
        $mb = max(1, min(64, self::getInt('CHUNK_SIZE_MB', 16)));
        return $mb * 1024 * 1024;
    }

    public static function tier2ThresholdBytes(): int
    {
        $mb = max(16, self::getInt('TIER2_THRESHOLD_MB', 64));
        return $mb * 1024 * 1024;
    }

    public static function slabMaxSizeBytes(): int
    {
        $mb = max(64, min(2048, self::getInt('SLAB_MAX_SIZE_MB', 512)));
        return $mb * 1024 * 1024;
    }

    public static function maxFileSizeBytes(): int
    {
        $gb = max(1, min(1024, self::getInt('MAX_FILE_SIZE_GB', 100)));
        return $gb * 1024 * 1024 * 1024;
    }

    public static function isDebug(): bool
    {
        return self::getBool('APP_DEBUG', false);
    }
}
