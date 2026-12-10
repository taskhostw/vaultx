<?php

declare(strict_types=1);

/**
 * VaultX — Single API Front Controller
 * Routes all /api/* requests, manages secure sessions, enforces error discipline,
 * and records API activity into system_metrics for the Governor inactivity gate.
 */

require_once dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use VaultX\Config\Env;
use VaultX\Controllers\AuthController;
use VaultX\Controllers\DownloadController;
use VaultX\Controllers\NodeController;
use VaultX\Controllers\ShareController;
use VaultX\Controllers\UploadController;
use VaultX\Database\Connection;
use VaultX\Http\ApiException;
use VaultX\Http\Http;
use VaultX\Security\Auth;

// Prevent PHP HTML error leaks on API endpoints
ini_set('display_errors', '0');
ini_set('log_errors', '1');

try {
    $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
    $rawPath = (string) (parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH) ?: '/');

    // Normalize relative path after /api (supports root and subdirectory deployments)
    $apiPos = strpos($rawPath, '/api');
    $path = $apiPos !== false ? substr($rawPath, $apiPos + 4) : $rawPath;
    $path = '/' . trim($path, '/');

    // Health check endpoint does NOT update last_api_activity so uptime probes do not stall Governor
    if ($path === '/health') {
        if ($method !== 'GET') {
            throw new ApiException(405, 'METHOD_NOT_ALLOWED', 'Only GET is allowed on /api/health.');
        }

        $dbOk = false;
        try {
            Connection::get()->query('SELECT 1');
            $dbOk = true;
        } catch (Throwable $e) {
            Http::log('app', 'error', 'Health check DB failure', ['error' => $e->getMessage()]);
        }

        Http::json([
            'ok' => $dbOk,
            'service' => 'vaultx',
            'db' => $dbOk ? 'ok' : 'unavailable',
            'time_utc' => gmdate('Y-m-d\TH:i:s\Z'),
        ], $dbOk ? 200 : 503);
    }

    // --- Controllers ---
    $authController = new AuthController();
    $nodeController = new NodeController();
    $uploadController = new UploadController();
    $downloadController = new DownloadController();
    $shareController = new ShareController();

    // --- Static Route Table ---
    $staticRoutes = [
        'GET' => [
            '/auth/session' => [$authController, 'session'],
            '/nodes' => [$nodeController, 'index'],
            '/nodes/keys' => [$nodeController, 'keys'],
            '/stats' => [$nodeController, 'stats'],
            '/shares' => [$shareController, 'index'],
        ],
        'POST' => [
            '/auth/login' => [$authController, 'login'],
            '/auth/2fa/verify' => [$authController, 'verify2fa'],
            '/auth/2fa/setup' => [$authController, 'setup2fa'],
            '/auth/2fa/enable' => [$authController, 'enable2fa'],
            '/auth/2fa/disable' => [$authController, 'disable2fa'],
            '/auth/register' => [$authController, 'register'],
            '/auth/vault-init' => [$authController, 'vaultInit'],
            '/auth/vault-rotate' => [$authController, 'vaultRotate'],
            '/auth/password' => [$authController, 'changePassword'],
            '/auth/logout' => [$authController, 'logout'],
            '/nodes/folder' => [$nodeController, 'createFolder'],
            '/nodes/trash/empty' => [$nodeController, 'emptyTrash'],
            '/upload/init' => [$uploadController, 'init'],
            '/upload/complete' => [$uploadController, 'complete'],
            '/shares' => [$shareController, 'create'],
        ],
        'PUT' => [
            '/upload/chunk' => [$uploadController, 'chunk'],
        ],
    ];

    // --- Parameterized Route Table ---
    $uuidPattern = '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})';
    $shareTokenPattern = '([0-9a-fA-F]{32})';

    /** @var list<array{0: string, 1: string, 2: callable, 3?: bool}> $patternRoutes */
    $patternRoutes = [
        ['GET', '#^/upload/status/' . $uuidPattern . '$#', [$uploadController, 'status'], false],
        ['DELETE', '#^/upload/' . $uuidPattern . '$#', [$uploadController, 'abort'], false],
        ['GET', '#^/download/' . $uuidPattern . '/manifest$#', [$downloadController, 'manifest'], false],
        ['GET', '#^/download/' . $uuidPattern . '/chunk/(\d+)$#', [$downloadController, 'chunk'], false],
        ['PATCH', '#^/nodes/' . $uuidPattern . '$#', [$nodeController, 'update'], false],
        ['POST', '#^/nodes/' . $uuidPattern . '/trash$#', [$nodeController, 'trash'], false],
        ['POST', '#^/nodes/' . $uuidPattern . '/restore$#', [$nodeController, 'restore'], false],
        ['DELETE', '#^/nodes/' . $uuidPattern . '$#', [$nodeController, 'destroy'], false],
        ['DELETE', '#^/shares/' . $shareTokenPattern . '$#', [$shareController, 'revoke'], false],
        ['GET', '#^/shares/' . $shareTokenPattern . '/manifest$#', [$shareController, 'publicManifest'], true],
        ['POST', '#^/shares/' . $shareTokenPattern . '/grant$#', [$shareController, 'publicGrant'], true],
        ['GET', '#^/shares/' . $shareTokenPattern . '/chunk/(\d+)$#', [$shareController, 'publicChunk'], true],
    ];

    // Match route FIRST before creating any PHP session file (prevents unauthenticated 404 session inode exhaustion!)
    $matchedHandler = null;
    $matchedArgs = [];
    $isPublicShareRoute = false;

    if (isset($staticRoutes[$method][$path])) {
        $matchedHandler = $staticRoutes[$method][$path];
    } else {
        foreach ($patternRoutes as [$routeMethod, $regex, $handler, $isPub]) {
            if ($routeMethod === $method && preg_match($regex, $path, $matches) === 1) {
                array_shift($matches);
                $matchedHandler = $handler;
                $matchedArgs = $matches;
                $isPublicShareRoute = $isPub;
                break;
            }
        }
    }

    if ($matchedHandler !== null) {
        // Only start a PHP session on non-public routes when either a session cookie exists OR it's an auth route
        $isAuthBootstrapRoute = str_starts_with($path, '/auth/');
        if (!$isPublicShareRoute && ($isAuthBootstrapRoute || Auth::hasSessionCookie())) {
            Auth::startSession();
        }

        // Only update Governor's last_api_activity on authenticated user traffic or active public chunk I/O
        // (Prevents unauthenticated 404/probe floods from starving Governor maintenance!)
        $isActivePublicIo = $isPublicShareRoute && str_contains($path, '/chunk/');
        if (Auth::isAuthenticated() || $isActivePublicIo) {
            try {
                Connection::touchApiActivity();
            } catch (Throwable $e) {
                Http::log('app', 'warning', 'Failed to update last_api_activity metric', ['error' => $e->getMessage()]);
            }
        }

        $matchedHandler(...$matchedArgs);
    }

    // Distinguish 405 Method Not Allowed from 404 Not Found without creating sessions or touching activity
    $matchedAllowedMethods = [];
    foreach ($patternRoutes as [$routeMethod, $regex]) {
        if (preg_match($regex, $path) === 1) {
            $matchedAllowedMethods[] = $routeMethod;
        }
    }
    foreach ($staticRoutes as $httpMethod => $methodRoutes) {
        if (isset($methodRoutes[$path])) {
            $matchedAllowedMethods[] = $httpMethod;
        }
    }

    if ($matchedAllowedMethods !== []) {
        $uniqueAllowed = array_values(array_unique($matchedAllowedMethods));
        Http::json(
            [
                'error' => [
                    'code' => 'METHOD_NOT_ALLOWED',
                    'message' => 'HTTP method not allowed for this endpoint.',
                ],
            ],
            405,
            ['Allow' => implode(', ', $uniqueAllowed)]
        );
    }

    throw new ApiException(404, 'NOT_FOUND', 'API endpoint not found.');
} catch (ApiException $e) {
    $headers = [];
    if (isset($e->details['retry_after']) && is_int($e->details['retry_after'])) {
        $headers['Retry-After'] = (string) $e->details['retry_after'];
    }

    $payload = [
        'error' => [
            'code' => $e->errorCode,
            'message' => $e->getMessage(),
        ],
    ];
    if ($e->details !== []) {
        $payload['error']['details'] = $e->details;
    }

    Http::json($payload, $e->statusCode, $headers);
} catch (Throwable $e) {
    Http::log('app', 'error', 'Unhandled API exception', [
        'class' => $e::class,
        'message' => $e->getMessage(),
        'file' => $e->getFile(),
        'line' => $e->getLine(),
    ]);

    $payload = [
        'error' => [
            'code' => 'INTERNAL_ERROR',
            'message' => Env::isDebug() ? $e->getMessage() : 'An internal server error occurred.',
        ],
    ];

    Http::json($payload, 500);
}
