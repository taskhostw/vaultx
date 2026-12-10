#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * VaultX — CLI Installer, ACID InnoDB Schema Migrator & Initial User Bootstrapper
 *
 * Usage:
 *   php bin/install.php
 *   php bin/install.php --migrate-only
 *   php bin/install.php --username=admin --password="StrongLoginPassword123!" --non-interactive
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI only.\n");
}

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use VaultX\Config\Env;
use VaultX\Database\Connection;
use VaultX\Security\Auth;

function out(string $msg): void
{
    fwrite(STDOUT, $msg . PHP_EOL);
}

function err(string $msg): void
{
    fwrite(STDERR, "[ERROR] " . $msg . PHP_EOL);
}

function promptLine(string $label, ?string $default = null): string
{
    $suffix = $default !== null ? " [{$default}]" : '';
    fwrite(STDOUT, "{$label}{$suffix}: ");
    $line = fgets(STDIN);
    if ($line === false) {
        return $default ?? '';
    }
    $trimmed = trim($line);
    return $trimmed !== '' ? $trimmed : ($default ?? '');
}

function promptPassword(string $label): string
{
    fwrite(STDOUT, "{$label}: ");
    if (DIRECTORY_SEPARATOR === '/' && function_exists('shell_exec')) {
        // Hide terminal echo on POSIX systems
        $sttyMode = trim((string) shell_exec('stty -g 2>/dev/null'));
        if ($sttyMode !== '') {
            shell_exec('stty -echo 2>/dev/null');
            $val = fgets(STDIN);
            shell_exec('stty ' . escapeshellarg($sttyMode) . ' 2>/dev/null');
            fwrite(STDOUT, PHP_EOL);
            return $val !== false ? rtrim($val, "\r\n") : '';
        }
    }
    $val = fgets(STDIN);
    return $val !== false ? rtrim($val, "\r\n") : '';
}

$options = getopt('', ['migrate-only', 'non-interactive', 'username:', 'password:', 'create-db']);
$migrateOnly = array_key_exists('migrate-only', $options);
$nonInteractive = array_key_exists('non-interactive', $options);
$createDb = array_key_exists('create-db', $options);

out('====================================================================');
out(' VaultX — Zero-Knowledge, Inode-Friendly & ACID Storage Installer');
out('====================================================================');

// 1. Runtime prerequisite checks
out('[1/5] Checking PHP runtime & extensions...');
if (version_compare(PHP_VERSION, '8.3.0', '<')) {
    err('PHP 8.3+ is required. Current version: ' . PHP_VERSION);
    exit(1);
}

$requiredExts = ['pdo', 'pdo_mysql', 'openssl', 'hash', 'json', 'mbstring', 'session'];
$missingExts = [];
foreach ($requiredExts as $ext) {
    if (!extension_loaded($ext)) {
        $missingExts[] = $ext;
    }
}
if ($missingExts !== []) {
    err('Missing required PHP extensions: ' . implode(', ', $missingExts));
    exit(1);
}
if (!in_array('argon2id', password_algos(), true)) {
    err('PHP build does not support PASSWORD_ARGON2ID.');
    exit(1);
}
if (!in_array('crc32c', hash_algos(), true)) {
    err('PHP hash extension does not support crc32c.');
    exit(1);
}
if (PHP_INT_SIZE < 8) {
    err('64-bit PHP is required for 60 GB+ file offset arithmetic.');
    exit(1);
}
out('  OK: PHP ' . PHP_VERSION . ' (64-bit, Argon2id, CRC32C, PDO MySQL)');

// 2. Ensure .env & storage directories exist
out('[2/5] Verifying .env and protected storage directories...');
$envFile = Env::projectRoot() . DIRECTORY_SEPARATOR . '.env';
$envExample = Env::projectRoot() . DIRECTORY_SEPARATOR . '.env.example';
if (!is_file($envFile)) {
    if (is_file($envExample)) {
        $envContent = (string) file_get_contents($envExample);
        $envContent = str_replace(
            'APP_TOTP_KEY=generate_64_hex_chars_via_install_php',
            'APP_TOTP_KEY=' . bin2hex(random_bytes(32)),
            $envContent
        );
        $envContent = str_replace(
            'APP_SHARE_HMAC_KEY=generate_64_hex_chars_via_install_php',
            'APP_SHARE_HMAC_KEY=' . bin2hex(random_bytes(32)),
            $envContent
        );
        file_put_contents($envFile, $envContent);
        @chmod($envFile, 0600);
        out('  Created .env from .env.example with fresh 256-bit APP_TOTP_KEY & APP_SHARE_HMAC_KEY.');
        Env::load($envFile, true);
    } else {
        err('.env and .env.example not found.');
        exit(1);
    }
} else {
    // .env already exists (e.g. copied by hand from .env.example): make sure the server-side secrets are real.
    // Leaving the placeholder in place would silently push the keys into the database, next to the data they protect.
    $envContent = (string) file_get_contents($envFile);
    $updated = $envContent;
    $generated = [];
    foreach (['APP_TOTP_KEY', 'APP_SHARE_HMAC_KEY'] as $secretName) {
        $pattern = '/^(' . $secretName . ')=(.*)$/m';
        if (preg_match($pattern, $updated, $m) === 1) {
            if (preg_match('/^[0-9a-fA-F]{64,}$/', trim($m[2])) !== 1) {
                $updated = (string) preg_replace_callback(
                    $pattern,
                    static fn (array $mm): string => $mm[1] . '=' . bin2hex(random_bytes(32)),
                    $updated,
                    1
                );
                $generated[] = $secretName;
            }
        } else {
            $updated = rtrim($updated, "\r\n") . PHP_EOL . $secretName . '=' . bin2hex(random_bytes(32)) . PHP_EOL;
            $generated[] = $secretName;
        }
    }
    if ($generated !== []) {
        if (file_put_contents($envFile, $updated) === false) {
            err('Could not write generated secrets to .env (check permissions).');
            exit(1);
        }
        @chmod($envFile, 0600);
        Env::load($envFile, true);
        out('  Generated fresh 256-bit secret(s) in existing .env: ' . implode(', ', $generated) . '.');
    }
}

$dirs = [
    Env::storagePath(),
    Env::slabsPath(),
    Env::logsPath(),
    Env::rateLimitPath(),
];
foreach ($dirs as $dir) {
    if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
        err("Failed to create directory: {$dir}");
        exit(1);
    }
    if (!is_writable($dir)) {
        err("Directory is not writable: {$dir}");
        exit(1);
    }
}
out('  OK: Storage directories verified (' . Env::storagePath() . ')');

// 3. Connect to MySQL / MariaDB (optionally create database)
out('[3/5] Connecting to MySQL / MariaDB...');
try {
    $host = Env::get('DB_HOST', '127.0.0.1') ?? '127.0.0.1';
    $port = Env::getInt('DB_PORT', 3306);
    $dbName = Env::require('DB_NAME');
    $dbUser = Env::require('DB_USER');
    $dbPass = Env::get('DB_PASS', '') ?? '';

    if ($createDb) {
        if (!preg_match('/^[a-zA-Z0-9_]+$/', $dbName)) {
            throw new RuntimeException('Invalid DB_NAME characters.');
        }
        $serverPdo = new PDO(
            sprintf('mysql:host=%s;port=%d;charset=utf8mb4', $host, $port),
            $dbUser,
            $dbPass,
            [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]
        );
        $serverPdo->exec(
            "CREATE DATABASE IF NOT EXISTS `{$dbName}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
        );
        $serverPdo = null;
    }

    $pdo = Connection::get();
    $version = (string) $pdo->query('SELECT VERSION()')->fetchColumn();
    out("  OK: Connected to {$dbName}@{$host}:{$port} (Server: {$version})");
} catch (Throwable $e) {
    err('Database connection failed: ' . $e->getMessage());
    exit(1);
}

// 4. Execute InnoDB ACID Schema Migration (exact Section 4 schema)
out('[4/5] Applying ACID InnoDB schema migrations...');
$ddlStatements = [
    'users' => <<<'SQL'
        CREATE TABLE IF NOT EXISTS users (
          id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          username VARCHAR(64) NOT NULL UNIQUE,
          auth_hash VARCHAR(255) NOT NULL,
          kdf_salt VARBINARY(32) NOT NULL,
          kdf_iterations INT UNSIGNED NOT NULL DEFAULT 600000,
          key_check_enc VARBINARY(128) NOT NULL,
          key_check_iv BINARY(12) NOT NULL,
          totp_secret VARBINARY(255) NULL,
          totp_enabled TINYINT(1) NOT NULL DEFAULT 0,
          totp_last_step BIGINT UNSIGNED NOT NULL DEFAULT 0,
          totp_recovery_hashes TEXT NULL,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    SQL,
    'slabs' => <<<'SQL'
        CREATE TABLE IF NOT EXISTS slabs (
          id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          tier TINYINT UNSIGNED NOT NULL,
          file_path VARCHAR(255) NOT NULL UNIQUE,
          write_cursor BIGINT UNSIGNED NOT NULL DEFAULT 16,
          live_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
          dead_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
          state ENUM('ACTIVE','SEALED','COMPACTING','RETIRED') NOT NULL DEFAULT 'ACTIVE',
          last_scrubbed_at DATETIME NULL,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_tier_state (tier, state)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    SQL,
    'nodes' => <<<'SQL'
        CREATE TABLE IF NOT EXISTS nodes (
          id BINARY(16) PRIMARY KEY,
          user_id INT UNSIGNED NOT NULL,
          parent_id BINARY(16) NULL,
          node_type ENUM('FOLDER','FILE') NOT NULL,
          file_fingerprint CHAR(64) NULL,
          total_size BIGINT UNSIGNED NOT NULL DEFAULT 0,
          total_chunks INT UNSIGNED NOT NULL DEFAULT 0,
          enc_meta MEDIUMBLOB NOT NULL,
          meta_iv BINARY(12) NOT NULL,
          wrapped_dek VARBINARY(128) NULL,
          state ENUM('UPLOADING','ACTIVE','TRASH','EXPIRED','DELETED') NOT NULL DEFAULT 'UPLOADING',
          expires_at DATETIME NULL,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
          INDEX idx_tree (user_id, parent_id, state),
          INDEX idx_resume (user_id, file_fingerprint, state),
          INDEX idx_expiry (state, expires_at),
          CONSTRAINT fk_nodes_user FOREIGN KEY (user_id) REFERENCES users(id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    SQL,
    'chunks' => <<<'SQL'
        CREATE TABLE IF NOT EXISTS chunks (
          id BINARY(16) PRIMARY KEY,
          node_id BINARY(16) NOT NULL,
          chunk_index INT UNSIGNED NOT NULL,
          slab_id INT UNSIGNED NOT NULL,
          byte_offset BIGINT UNSIGNED NOT NULL,
          byte_length INT UNSIGNED NOT NULL,
          plain_length INT UNSIGNED NOT NULL,
          iv BINARY(12) NOT NULL,
          frame_crc32 INT UNSIGNED NOT NULL,
          state ENUM('PENDING','COMMITTED','DEAD') NOT NULL DEFAULT 'PENDING',
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          UNIQUE KEY uq_node_chunk (node_id, chunk_index),
          INDEX idx_slab_state (slab_id, state),
          INDEX idx_pending_cleanup (state, created_at),
          CONSTRAINT fk_chunks_node FOREIGN KEY (node_id) REFERENCES nodes(id),
          CONSTRAINT fk_chunks_slab FOREIGN KEY (slab_id) REFERENCES slabs(id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    SQL,
    'shares' => <<<'SQL'
        CREATE TABLE IF NOT EXISTS shares (
          token CHAR(32) PRIMARY KEY,
          node_id BINARY(16) NOT NULL,
          wrapped_dek_share VARBINARY(128) NOT NULL,
          max_reads INT UNSIGNED NULL,
          read_count INT UNSIGNED NOT NULL DEFAULT 0,
          expires_at DATETIME NULL,
          created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_share_expiry (expires_at),
          CONSTRAINT fk_shares_node FOREIGN KEY (node_id) REFERENCES nodes(id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    SQL,
    'system_metrics' => <<<'SQL'
        CREATE TABLE IF NOT EXISTS system_metrics (
          metric_key VARCHAR(64) PRIMARY KEY,
          metric_value VARCHAR(255) NOT NULL,
          updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    SQL,
];

try {
    foreach ($ddlStatements as $table => $sql) {
        $pdo->exec($sql);
        out("  OK: Table `{$table}` ready.");
    }

    // Idempotent column migrations for existing 1.0.0 installs (TOTP 2FA support)
    $userCols = array_column(
        $pdo->query('SHOW COLUMNS FROM users')->fetchAll(),
        'Field'
    );
    $alterAdditions = [
        'totp_secret' => 'ADD COLUMN totp_secret VARBINARY(255) NULL AFTER key_check_iv',
        'totp_enabled' => 'ADD COLUMN totp_enabled TINYINT(1) NOT NULL DEFAULT 0 AFTER totp_secret',
        'totp_last_step' => 'ADD COLUMN totp_last_step BIGINT UNSIGNED NOT NULL DEFAULT 0 AFTER totp_enabled',
        'totp_recovery_hashes' => 'ADD COLUMN totp_recovery_hashes TEXT NULL AFTER totp_last_step',
    ];
    foreach ($alterAdditions as $col => $clause) {
        if (!in_array($col, $userCols, true)) {
            $pdo->exec("ALTER TABLE users {$clause}");
            out("  OK: Migrated column `users.{$col}`.");
        }
    }

    Connection::setMetric('schema_version', '1.1.0');
    if (Connection::getMetric('installed_at') === null) {
        Connection::setMetric('installed_at', gmdate('Y-m-d H:i:s'));
    }
    if (Connection::getMetric('last_api_activity') === null) {
        Connection::touchApiActivity();
    }
    out('  OK: Baseline system_metrics initialized.');
} catch (Throwable $e) {
    err('Schema migration failed: ' . $e->getMessage());
    exit(1);
}

// 5. Initial user creation (Zero-Knowledge: KEK is initialized in browser on first login)
out('[5/5] Checking initial user setup...');
if ($migrateOnly) {
    out('  Skipped (--migrate-only specified).');
    out('Installation complete.');
    exit(0);
}

$existingUsers = (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
if ($existingUsers > 0 && !isset($options['username'])) {
    out("  {$existingUsers} user(s) already exist. Pass --username=... to add another user.");
    out('Installation complete.');
    exit(0);
}

$username = is_string($options['username'] ?? null) ? trim($options['username']) : '';
$password = is_string($options['password'] ?? null) ? $options['password'] : '';

if ($username === '') {
    if ($nonInteractive) {
        err('--username is required in --non-interactive mode.');
        exit(1);
    }
    $username = promptLine('Enter initial admin username', 'admin');
}

if (!preg_match('/^[a-zA-Z0-9._-]{3,64}$/', $username)) {
    err('Username must be 3-64 characters (letters, numbers, ., _, -).');
    exit(1);
}

if ($password === '') {
    if ($nonInteractive) {
        err('--password is required in --non-interactive mode.');
        exit(1);
    }
    $password = promptPassword('Enter account login password (min 10 chars, independent of Vault KEK)');
    $confirm = promptPassword('Confirm account login password');
    if ($password !== $confirm) {
        err('Passwords do not match.');
        exit(1);
    }
}

if (strlen($password) < 10 || strlen($password) > 1024) {
    err('Password must be between 10 and 1024 characters.');
    exit(1);
}

try {
    $authHash = Auth::hashPassword($password);
    $kdfSalt = random_bytes(32);
    $kdfIterations = max(Env::MIN_KDF_ITERATIONS, Env::getInt('KDF_DEFAULT_ITERATIONS', Env::MIN_KDF_ITERATIONS));
    // Empty key_check_enc signals first-login browser-only Zero-Knowledge Master Key setup
    $emptyKeyCheck = '';
    $zeroIv = str_repeat("\0", 12);

    $stmt = $pdo->prepare(
        'INSERT INTO users (username, auth_hash, kdf_salt, kdf_iterations, key_check_enc, key_check_iv) ' .
        'VALUES (:username, :auth_hash, :kdf_salt, :kdf_iterations, :key_check_enc, :key_check_iv)'
    );
    $stmt->bindValue(':username', $username, PDO::PARAM_STR);
    $stmt->bindValue(':auth_hash', $authHash, PDO::PARAM_STR);
    $stmt->bindValue(':kdf_salt', $kdfSalt, PDO::PARAM_LOB);
    $stmt->bindValue(':kdf_iterations', $kdfIterations, PDO::PARAM_INT);
    $stmt->bindValue(':key_check_enc', $emptyKeyCheck, PDO::PARAM_LOB);
    $stmt->bindValue(':key_check_iv', $zeroIv, PDO::PARAM_LOB);
    $stmt->execute();

    out("  OK: User '{$username}' created (Argon2id + 32-byte kdf_salt, {$kdfIterations} PBKDF2 iterations).");
    out('  NOTE: Vault Master Key (KEK) will be created locally in your browser on first login (100% Zero-Knowledge).');
} catch (PDOException $e) {
    if ((int) ($e->errorInfo[1] ?? 0) === 1062) {
        err("User '{$username}' already exists.");
        exit(1);
    }
    err('Failed to create user: ' . $e->getMessage());
    exit(1);
}

out('====================================================================');
out(' VaultX installation & migration completed successfully.');
out('====================================================================');
exit(0);
