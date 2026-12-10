<?php

declare(strict_types=1);

namespace VaultX\Database;

use PDO;
use PDOException;
use Throwable;
use VaultX\Config\Env;

final class Connection
{
    private static ?PDO $instance = null;

    private function __construct() {}

    public static function get(): PDO
    {
        if (self::$instance !== null) {
            return self::$instance;
        }

        $host = Env::get('DB_HOST', '127.0.0.1') ?? '127.0.0.1';
        $port = Env::getInt('DB_PORT', 3306);
        $name = Env::require('DB_NAME');
        $user = Env::require('DB_USER');
        $pass = Env::get('DB_PASS', '') ?? '';

        $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4', $host, $port, $name);

        $pdo = new PDO($dsn, $user, $pass, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_STRINGIFY_FETCHES => false,
            PDO::ATTR_TIMEOUT => 5,
        ]);

        // Enforce UTC & strict ACID SQL mode across PHP 8.3 - 8.5 without deprecated driver constants
        $pdo->exec(
            "SET time_zone = '+00:00', " .
            "sql_mode = 'STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'"
        );

        self::$instance = $pdo;
        return self::$instance;
    }

    /**
     * Allows injecting a custom PDO connection (e.g., installer or isolated test harness).
     */
    public static function setInstance(?PDO $pdo): void
    {
        self::$instance = $pdo;
    }

    public static function disconnect(): void
    {
        self::$instance = null;
    }

    /**
     * Execute a callable inside an InnoDB ACID transaction.
     *
     * @template T
     * @param callable(PDO): T $callback
     * @return T
     */
    public static function transaction(callable $callback): mixed
    {
        $pdo = self::get();
        $startedHere = !$pdo->inTransaction();

        if ($startedHere) {
            $pdo->beginTransaction();
        }

        try {
            $result = $callback($pdo);
            if ($startedHere && $pdo->inTransaction()) {
                $pdo->commit();
            }
            return $result;
        } catch (Throwable $e) {
            if ($startedHere && $pdo->inTransaction()) {
                $pdo->rollBack();
            }
            throw $e;
        }
    }

    /**
     * Execute a short transaction with automatic retry on InnoDB deadlock (1213) or lock wait timeout (1205).
     *
     * @template T
     * @param callable(PDO): T $callback
     * @return T
     */
    public static function transactionWithRetry(callable $callback, int $maxAttempts = 3): mixed
    {
        $attempt = 0;

        while (true) {
            $attempt++;
            try {
                return self::transaction($callback);
            } catch (PDOException $e) {
                $sqlState = (string) ($e->errorInfo[0] ?? '');
                $driverCode = (int) ($e->errorInfo[1] ?? 0);
                $isRetryable = $sqlState === '40001' || $driverCode === 1213 || $driverCode === 1205;

                if (!$isRetryable || $attempt >= $maxAttempts) {
                    throw $e;
                }

                // Short jittered backoff (15ms - 60ms) before retrying lock acquisition
                usleep(random_int(15000, 60000) * $attempt);
            }
        }
    }

    /**
     * Upsert a key/value pair into system_metrics.
     */
    public static function setMetric(string $key, string $value): void
    {
        $pdo = self::get();
        $stmt = $pdo->prepare(
            'INSERT INTO system_metrics (metric_key, metric_value, updated_at) ' .
            'VALUES (:key, :val, UTC_TIMESTAMP()) ' .
            'ON DUPLICATE KEY UPDATE metric_value = VALUES(metric_value), updated_at = UTC_TIMESTAMP()'
        );
        $stmt->execute([
            ':key' => $key,
            ':val' => $value,
        ]);
    }

    public static function getMetric(string $key): ?string
    {
        $pdo = self::get();
        $stmt = $pdo->prepare('SELECT metric_value FROM system_metrics WHERE metric_key = :key LIMIT 1');
        $stmt->execute([':key' => $key]);
        $row = $stmt->fetch();
        return $row !== false ? (string) $row['metric_value'] : null;
    }

    /**
     * Record last API activity timestamp for the Governor inactivity gate.
     */
    public static function touchApiActivity(): void
    {
        self::setMetric('last_api_activity', gmdate('Y-m-d H:i:s'));
    }
}
