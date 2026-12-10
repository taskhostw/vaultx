<?php

declare(strict_types=1);

namespace VaultX\Support;

use VaultX\Http\ApiException;

final class Uuid
{
    private const string UUID_REGEX = '/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/';

    /**
     * Generate a 16-byte raw RFC 9562 UUIDv7 (time-ordered for InnoDB clustered PK efficiency).
     */
    public static function v7Bytes(): string
    {
        $ms = (int) floor(microtime(true) * 1000.0);
        $rand = random_bytes(10);

        // 48-bit big-endian Unix epoch milliseconds
        $timeHex = str_pad(dechex($ms), 12, '0', STR_PAD_LEFT);
        $timeBytes = hex2bin(substr($timeHex, -12));
        if ($timeBytes === false || strlen($timeBytes) !== 6) {
            $timeBytes = random_bytes(6);
        }

        // Set version 7 (0111xxxx) in byte 6
        $rand[0] = chr((ord($rand[0]) & 0x0F) | 0x70);
        // Set RFC 4122/9562 variant (10xxxxxx) in byte 8
        $rand[2] = chr((ord($rand[2]) & 0x3F) | 0x80);

        return $timeBytes . $rand;
    }

    /**
     * Convert 16 raw bytes into canonical lowercase 36-char UUID string.
     */
    public static function toString(string $raw16): string
    {
        if (strlen($raw16) !== 16) {
            throw new \InvalidArgumentException('UUID raw binary must be exactly 16 bytes.');
        }

        $hex = bin2hex($raw16);
        return sprintf(
            '%s-%s-%s-%s-%s',
            substr($hex, 0, 8),
            substr($hex, 8, 4),
            substr($hex, 12, 4),
            substr($hex, 16, 4),
            substr($hex, 20, 12)
        );
    }

    /**
     * Parse canonical 36-char UUID string into 16 raw bytes.
     */
    public static function fromString(mixed $uuid, string $fieldName = 'id'): string
    {
        if (!is_string($uuid) || !preg_match(self::UUID_REGEX, $uuid)) {
            throw new ApiException(422, 'VALIDATION_ERROR', "Field '{$fieldName}' must be a valid UUID.");
        }

        $bytes = hex2bin(str_replace('-', '', strtolower($uuid)));
        if ($bytes === false || strlen($bytes) !== 16) {
            throw new ApiException(422, 'VALIDATION_ERROR', "Field '{$fieldName}' could not be decoded as UUID.");
        }

        return $bytes;
    }

    public static function isValid(mixed $uuid): bool
    {
        return is_string($uuid) && preg_match(self::UUID_REGEX, $uuid) === 1;
    }
}
