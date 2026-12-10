<?php

declare(strict_types=1);

namespace VaultX\Http;

use JsonException;
use VaultX\Config\Env;

final class Http
{
    public const int MAX_JSON_BODY_BYTES = 2 * 1024 * 1024; // 2 MB cap for metadata JSON

    /**
     * Read and decode JSON request body safely with strict size cap.
     *
     * @return array<string, mixed>
     */
    public static function jsonBody(int $maxBytes = self::MAX_JSON_BODY_BYTES): array
    {
        $raw = file_get_contents('php://input', false, null, 0, $maxBytes + 1);
        if ($raw === false) {
            throw new ApiException(400, 'READ_ERROR', 'Unable to read request body.');
        }
        if (strlen($raw) > $maxBytes) {
            throw new ApiException(413, 'PAYLOAD_TOO_LARGE', 'JSON request body exceeds maximum allowed size.');
        }
        if (trim($raw) === '') {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new ApiException(400, 'INVALID_JSON', 'Malformed JSON request body.');
        }

        if (!is_array($decoded)) {
            throw new ApiException(400, 'INVALID_JSON', 'JSON request body must be an object.');
        }

        return $decoded;
    }

    /**
     * Emit a JSON response with security headers.
     *
     * @param array<string, mixed> $payload
     * @param array<string, string> $headers
     */
    public static function json(array $payload, int $status = 200, array $headers = []): never
    {
        if (!headers_sent()) {
            http_response_code($status);
            header('Content-Type: application/json; charset=utf-8');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            header('Pragma: no-cache');
            header('X-Content-Type-Options: nosniff');
            header('X-Frame-Options: DENY');
            foreach ($headers as $name => $value) {
                header("{$name}: {$value}");
            }
        }

        echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        exit;
    }

    /**
     * Strict Base64 decoder (rejects non-base64 characters).
     */
    public static function decodeBase64Strict(mixed $input, string $fieldName, int $minBytes, int $maxBytes): string
    {
        if (!is_string($input) || $input === '') {
            throw new ApiException(422, 'VALIDATION_ERROR', "Field '{$fieldName}' must be a non-empty base64 string.");
        }

        $decoded = base64_decode($input, true);
        if ($decoded === false) {
            throw new ApiException(422, 'VALIDATION_ERROR', "Field '{$fieldName}' contains invalid base64 data.");
        }

        $len = strlen($decoded);
        if ($len < $minBytes || $len > $maxBytes) {
            throw new ApiException(
                422,
                'VALIDATION_ERROR',
                "Field '{$fieldName}' decoded length must be between {$minBytes} and {$maxBytes} bytes."
            );
        }

        return $decoded;
    }

    /**
     * Structured append-only log writer under storage/logs/.
     *
     * @param array<string, mixed> $context
     */
    public static function log(string $channel, string $level, string $message, array $context = []): void
    {
        $dir = Env::logsPath();
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }

        $safeChannel = preg_replace('/[^a-zA-Z0-9_-]/', '', $channel) ?: 'app';
        $entry = [
            'ts' => gmdate('Y-m-d\TH:i:s\Z'),
            'level' => strtoupper($level),
            'msg' => $message,
        ];
        if ($context !== []) {
            $entry['ctx'] = $context;
        }

        $line = json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL;
        @file_put_contents($dir . DIRECTORY_SEPARATOR . $safeChannel . '.log', $line, FILE_APPEND | LOCK_EX);
    }
}
