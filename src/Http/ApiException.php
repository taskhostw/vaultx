<?php

declare(strict_types=1);

namespace VaultX\Http;

use RuntimeException;

final class ApiException extends RuntimeException
{
    public readonly int $statusCode;
    public readonly string $errorCode;
    /** @var array<string, mixed> */
    public readonly array $details;

    /**
     * @param array<string, mixed> $details
     */
    public function __construct(
        int $statusCode,
        string $errorCode,
        string $message,
        array $details = []
    ) {
        parent::__construct($message, $statusCode);
        $this->statusCode = $statusCode;
        $this->errorCode = $errorCode;
        $this->details = $details;
    }
}
