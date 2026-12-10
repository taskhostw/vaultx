<?php

declare(strict_types=1);

/**
 * VaultX PSR-4 Lightweight Autoloader & Runtime Bootstrap
 * Zero external frameworks, zero vendor dependencies.
 */

if (!defined('VAULTX_ROOT')) {
    define('VAULTX_ROOT', dirname(__DIR__));
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'VaultX\\';
    $len = strlen($prefix);
    if (strncmp($prefix, $class, $len) !== 0) {
        return;
    }

    $relativeClass = substr($class, $len);
    $file = VAULTX_ROOT . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR
        . str_replace('\\', DIRECTORY_SEPARATOR, $relativeClass) . '.php';

    if (is_file($file)) {
        require $file;
    }
});

// Load environment configuration once
VaultX\Config\Env::load();

// Enforce UTC across all PHP date/time operations
date_default_timezone_set('UTC');
