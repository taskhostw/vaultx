<?php

declare(strict_types=1);

/**
 * VaultX — Local Development Router for PHP Built-in Server
 * Usage: php -S localhost:8080 -t public public/router.php
 */

if (PHP_SAPI !== 'cli-server') {
    http_response_code(403);
    exit('Forbidden');
}

$path = (string) (parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/');

// Block dotfiles (e.g. .htaccess, .env)
if (preg_match('#/\.#', $path) === 1) {
    http_response_code(403);
    exit('Forbidden');
}

// Route /api/* to single API Front Controller
if ($path === '/api' || str_starts_with($path, '/api/')) {
    require __DIR__ . DIRECTORY_SEPARATOR . 'api' . DIRECTORY_SEPARATOR . 'index.php';
    return true;
}

// Let PHP built-in server serve existing static assets under public/ directly
$publicRoot = realpath(__DIR__);
$candidate = $publicRoot !== false ? realpath($publicRoot . DIRECTORY_SEPARATOR . ltrim($path, '/')) : false;
if (
    $publicRoot !== false
    && $candidate !== false
    && str_starts_with($candidate, $publicRoot . DIRECTORY_SEPARATOR)
    && is_file($candidate)
) {
    return false;
}

// SPA fallback (including /s/<token> Zero-Knowledge shares)
require __DIR__ . DIRECTORY_SEPARATOR . 'index.php';
return true;
