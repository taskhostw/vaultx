<?php

declare(strict_types=1);

namespace VaultX\Security;

use VaultX\Http\ApiException;

final class Csrf
{
    private const string SESSION_KEY = 'csrf_token';

    public static function token(): string
    {
        if (
            !isset($_SESSION[self::SESSION_KEY])
            || !is_string($_SESSION[self::SESSION_KEY])
            || strlen($_SESSION[self::SESSION_KEY]) !== 64
        ) {
            $_SESSION[self::SESSION_KEY] = bin2hex(random_bytes(32));
        }

        return $_SESSION[self::SESSION_KEY];
    }

    public static function rotate(): string
    {
        $_SESSION[self::SESSION_KEY] = bin2hex(random_bytes(32));
        return $_SESSION[self::SESSION_KEY];
    }

    /**
     * @param array<string, mixed>|null $body
     */
    public static function extract(?array $body = null): ?string
    {
        $header = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? null;
        if (is_string($header) && $header !== '') {
            return trim($header);
        }

        if ($body !== null && isset($body['_csrf']) && is_string($body['_csrf']) && $body['_csrf'] !== '') {
            return trim($body['_csrf']);
        }

        return null;
    }

    public static function validate(?string $provided): bool
    {
        if ($provided === null || $provided === '') {
            return false;
        }

        $expected = $_SESSION[self::SESSION_KEY] ?? null;
        if (!is_string($expected) || strlen($expected) !== 64) {
            return false;
        }

        return hash_equals($expected, $provided);
    }

    /**
     * @param array<string, mixed>|null $body
     */
    public static function verifyOrFail(?array $body = null): void
    {
        if (!self::validate(self::extract($body))) {
            throw new ApiException(403, 'CSRF_INVALID', 'Invalid or missing CSRF token.');
        }
    }
}
