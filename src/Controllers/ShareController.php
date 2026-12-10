<?php

declare(strict_types=1);

namespace VaultX\Controllers;

use PDO;
use VaultX\Config\Env;
use VaultX\Database\Connection;
use VaultX\Http\ApiException;
use VaultX\Http\Http;
use VaultX\Security\Auth;
use VaultX\Security\Csrf;
use VaultX\Storage\FrameCodec;
use VaultX\Storage\SlabManager;
use VaultX\Support\Uuid;

/**
 * Zero-Knowledge URL Fragment Share Controller.
 *
 * The server stores ONLY `wrapped_dek_share` (DEK wrapped by client-generated 256-bit ShareKey).
 * The ShareKey itself lives exclusively in the URL `#fragment` and is NEVER transmitted to the server.
 * Supports TTL (`expires_at`), read limits (`max_reads`), and signed download grants so `max_reads = 1`
 * works seamlessly across multi-chunk 60 GB+ streaming downloads.
 */
final class ShareController
{
    private const int GRANT_TTL_SECONDS = 21600; // 6 hours for multi-chunk 60 GB+ share downloads

    /**
     * GET /api/shares[?node_id=<uuid>]
     * Lists active shares belonging to the authenticated user.
     */
    public function index(): never
    {
        $auth = Auth::requireAuth();
        $pdo = Connection::get();

        $nodeParam = isset($_GET['node_id']) && is_string($_GET['node_id']) ? trim($_GET['node_id']) : '';

        if ($nodeParam !== '') {
            $nodeIdRaw = Uuid::fromString($nodeParam, 'node_id');
            $stmt = $pdo->prepare(
                'SELECT s.token, s.node_id, s.max_reads, s.read_count, s.expires_at, s.created_at ' .
                'FROM shares s ' .
                'INNER JOIN nodes n ON n.id = s.node_id ' .
                'WHERE n.user_id = :uid AND s.node_id = :nid AND n.state = \'ACTIVE\' ' .
                'AND (s.expires_at IS NULL OR s.expires_at > UTC_TIMESTAMP()) ' .
                'AND (s.max_reads IS NULL OR s.read_count < s.max_reads) ' .
                'ORDER BY s.created_at DESC'
            );
            $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $stmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $stmt->execute();
        } else {
            $stmt = $pdo->prepare(
                'SELECT s.token, s.node_id, s.max_reads, s.read_count, s.expires_at, s.created_at ' .
                'FROM shares s ' .
                'INNER JOIN nodes n ON n.id = s.node_id ' .
                'WHERE n.user_id = :uid AND n.state = \'ACTIVE\' ' .
                'AND (s.expires_at IS NULL OR s.expires_at > UTC_TIMESTAMP()) ' .
                'AND (s.max_reads IS NULL OR s.read_count < s.max_reads) ' .
                'ORDER BY s.created_at DESC'
            );
            $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $stmt->execute();
        }

        $shares = [];
        foreach ($stmt->fetchAll() as $row) {
            $shares[] = [
                'token' => (string) $row['token'],
                'node_id' => Uuid::toString((string) $row['node_id']),
                'max_reads' => $row['max_reads'] !== null ? (int) $row['max_reads'] : null,
                'read_count' => (int) $row['read_count'],
                'expires_at' => $row['expires_at'],
                'created_at' => (string) $row['created_at'],
            ];
        }

        Http::json(['shares' => $shares]);
    }

    /**
     * POST /api/shares
     * Creates a new Zero-Knowledge share entry holding wrapped_dek_share (never the ShareKey).
     */
    public function create(): never
    {
        $auth = Auth::requireAuth();
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $nodeIdRaw = Uuid::fromString($body['node_id'] ?? null, 'node_id');
        $wrappedDekShare = Http::decodeBase64Strict($body['wrapped_dek_share'] ?? null, 'wrapped_dek_share', 16, 128);
        $expiresAtSql = UploadController::parseOptionalFutureUtc($body['expires_at'] ?? null);

        $maxReads = null;
        if (isset($body['max_reads']) && $body['max_reads'] !== null && $body['max_reads'] !== '') {
            $mr = filter_var($body['max_reads'], FILTER_VALIDATE_INT);
            if ($mr === false || $mr < 1 || $mr > 100000) {
                throw new ApiException(422, 'VALIDATION_ERROR', 'max_reads must be an integer between 1 and 100000.');
            }
            $maxReads = (int) $mr;
        }

        $token = bin2hex(random_bytes(16)); // 32 lowercase hex chars (128-bit entropy)

        $created = Connection::transaction(static function (PDO $pdo) use (
            $auth,
            $nodeIdRaw,
            $token,
            $wrappedDekShare,
            $maxReads,
            $expiresAtSql
        ): array {
            $nStmt = $pdo->prepare(
                'SELECT id, expires_at FROM nodes ' .
                'WHERE id = :nid AND user_id = :uid AND node_type = \'FILE\' AND state = \'ACTIVE\' ' .
                'AND wrapped_dek IS NOT NULL ' .
                'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) LIMIT 1'
            );
            $nStmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $nStmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $nStmt->execute();
            $node = $nStmt->fetch();

            if ($node === false) {
                throw new ApiException(404, 'NODE_NOT_FOUND', 'Active shareable file not found.');
            }

            // Cap share expiry to node's own TTL if node expires earlier
            $effectiveExpiry = $expiresAtSql;
            if ($node['expires_at'] !== null) {
                if ($effectiveExpiry === null || $node['expires_at'] < $effectiveExpiry) {
                    $effectiveExpiry = (string) $node['expires_at'];
                }
            }

            $ins = $pdo->prepare(
                'INSERT INTO shares (token, node_id, wrapped_dek_share, max_reads, read_count, expires_at) ' .
                'VALUES (:token, :nid, :wdek, :max_reads, 0, :exp)'
            );
            $ins->bindValue(':token', $token, PDO::PARAM_STR);
            $ins->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $ins->bindValue(':wdek', $wrappedDekShare, PDO::PARAM_LOB);
            if ($maxReads === null) {
                $ins->bindValue(':max_reads', null, PDO::PARAM_NULL);
            } else {
                $ins->bindValue(':max_reads', $maxReads, PDO::PARAM_INT);
            }
            if ($effectiveExpiry === null) {
                $ins->bindValue(':exp', null, PDO::PARAM_NULL);
            } else {
                $ins->bindValue(':exp', $effectiveExpiry, PDO::PARAM_STR);
            }
            $ins->execute();

            return [
                'token' => $token,
                'node_id' => Uuid::toString($nodeIdRaw),
                'max_reads' => $maxReads,
                'read_count' => 0,
                'expires_at' => $effectiveExpiry,
            ];
        });

        Http::json(['ok' => true, 'share' => $created], 201);
    }

    /**
     * DELETE /api/shares/{token}
     * Revokes a share and crypto-shreds its wrapped_dek_share.
     */
    public function revoke(string $token): never
    {
        $auth = Auth::requireAuth();
        Csrf::verifyOrFail();
        $cleanToken = self::validateToken($token);

        Connection::transaction(static function (PDO $pdo) use ($auth, $cleanToken): void {
            $sel = $pdo->prepare(
                'SELECT s.token FROM shares s ' .
                'INNER JOIN nodes n ON n.id = s.node_id ' .
                'WHERE s.token = :tok AND n.user_id = :uid LIMIT 1 FOR UPDATE'
            );
            $sel->execute([':tok' => $cleanToken, ':uid' => $auth['id']]);
            if ($sel->fetch() === false) {
                throw new ApiException(404, 'SHARE_NOT_FOUND', 'Share link not found.');
            }

            // Overwrite wrapped_dek_share with random bytes before deleting row (Crypto-Shredding)
            $shred = $pdo->prepare('UPDATE shares SET wrapped_dek_share = :junk WHERE token = :tok');
            $shred->bindValue(':junk', random_bytes(60), PDO::PARAM_LOB);
            $shred->bindValue(':tok', $cleanToken, PDO::PARAM_STR);
            $shred->execute();

            $del = $pdo->prepare('DELETE FROM shares WHERE token = :tok');
            $del->execute([':tok' => $cleanToken]);
        });

        Http::json(['ok' => true]);
    }

    /**
     * GET /api/shares/{token}/manifest
     * Strictly read-only public inspection endpoint for share recipients.
     * When max_reads is set, chunk descriptors are withheld until POST /api/shares/{token}/grant consumes a read.
     */
    public function publicManifest(string $token): never
    {
        $cleanToken = self::validateToken($token);
        self::enforcePublicRateLimit('public_share_manifest', 60);

        $pdo = Connection::get();
        $stmt = $pdo->prepare(
            'SELECT s.token, s.node_id, s.wrapped_dek_share, s.max_reads, s.read_count, s.expires_at AS share_expires_at, ' .
            '       n.total_size, n.total_chunks, n.enc_meta, n.meta_iv, n.state AS node_state, n.expires_at AS node_expires_at, n.wrapped_dek ' .
            'FROM shares s ' .
            'INNER JOIN nodes n ON n.id = s.node_id ' .
            'WHERE s.token = :tok LIMIT 1'
        );
        $stmt->execute([':tok' => $cleanToken]);
        $row = $stmt->fetch();

        if ($row === false) {
            throw new ApiException(404, 'SHARE_NOT_FOUND', 'Paylaşım bağlantısı bulunamadı veya iptal edildi.');
        }

        self::assertShareAccessible($row, true);

        $requiresGrant = $row['max_reads'] !== null;
        $chunks = $requiresGrant ? [] : self::fetchCommittedChunks($pdo, (string) $row['node_id']);

        Http::json([
            'token' => $cleanToken,
            'node_id' => Uuid::toString((string) $row['node_id']),
            'total_size' => (int) $row['total_size'],
            'total_chunks' => (int) $row['total_chunks'],
            'enc_meta' => base64_encode((string) $row['enc_meta']),
            'meta_iv' => base64_encode((string) $row['meta_iv']),
            'wrapped_dek_share' => base64_encode((string) $row['wrapped_dek_share']),
            'max_reads' => $row['max_reads'] !== null ? (int) $row['max_reads'] : null,
            'read_count' => (int) $row['read_count'],
            'expires_at' => $row['share_expires_at'] ?? $row['node_expires_at'],
            'requires_grant' => $requiresGrant,
            'download_grant' => null,
            'chunks' => $chunks,
        ]);
    }

    /**
     * POST /api/shares/{token}/grant
     * Atomically consumes 1 read (for max_reads-limited shares) and issues a signed multi-chunk
     * download grant along with the complete manifest + chunk descriptors.
     */
    public function publicGrant(string $token): never
    {
        $cleanToken = self::validateToken($token);
        self::enforcePublicRateLimit('public_share_grant', 30);

        $data = Connection::transaction(static function (PDO $pdo) use ($cleanToken): array {
            $stmt = $pdo->prepare(
                'SELECT s.token, s.node_id, s.wrapped_dek_share, s.max_reads, s.read_count, s.expires_at AS share_expires_at, ' .
                '       n.total_size, n.total_chunks, n.enc_meta, n.meta_iv, n.state AS node_state, n.expires_at AS node_expires_at, n.wrapped_dek ' .
                'FROM shares s ' .
                'INNER JOIN nodes n ON n.id = s.node_id ' .
                'WHERE s.token = :tok LIMIT 1 FOR UPDATE'
            );
            $stmt->execute([':tok' => $cleanToken]);
            $row = $stmt->fetch();

            if ($row === false) {
                throw new ApiException(404, 'SHARE_NOT_FOUND', 'Paylaşım bağlantısı bulunamadı veya iptal edildi.');
            }

            self::assertShareAccessible($row, true);

            $upd = $pdo->prepare('UPDATE shares SET read_count = read_count + 1 WHERE token = :tok');
            $upd->execute([':tok' => $cleanToken]);
            $readCount = (int) $row['read_count'] + 1;
            $grant = self::issueDownloadGrant($cleanToken, $readCount);

            $chunks = self::fetchCommittedChunks($pdo, (string) $row['node_id']);

            return [
                'token' => $cleanToken,
                'node_id' => Uuid::toString((string) $row['node_id']),
                'total_size' => (int) $row['total_size'],
                'total_chunks' => (int) $row['total_chunks'],
                'enc_meta' => base64_encode((string) $row['enc_meta']),
                'meta_iv' => base64_encode((string) $row['meta_iv']),
                'wrapped_dek_share' => base64_encode((string) $row['wrapped_dek_share']),
                'max_reads' => $row['max_reads'] !== null ? (int) $row['max_reads'] : null,
                'read_count' => $readCount,
                'expires_at' => $row['share_expires_at'] ?? $row['node_expires_at'],
                'download_grant' => $grant,
                'chunks' => $chunks,
            ];
        });

        Http::json($data);
    }

    /**
     * GET /api/shares/{token}/chunk/{chunkIndex}[?grant=...]
     * Public O(1) fseek() streaming chunk endpoint for share recipients.
     * Strictly requires a valid signed `grant` whenever `max_reads` is configured (prevents burn-after-reading bypass!).
     */
    public function publicChunk(string $token, string $chunkIndexStr): never
    {
        $cleanToken = self::validateToken($token);
        self::enforcePublicRateLimit('public_share_chunk', 600);

        $chunkIndex = filter_var($chunkIndexStr, FILTER_VALIDATE_INT);
        if ($chunkIndex === false || $chunkIndex < 0) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'Invalid chunk index.');
        }

        $grant = isset($_GET['grant']) && is_string($_GET['grant']) ? trim($_GET['grant']) : '';
        $hasValidGrant = $grant !== '' && self::verifyDownloadGrant($cleanToken, $grant);

        $pdo = Connection::get();
        $stmt = $pdo->prepare(
            'SELECT s.token, s.node_id, s.max_reads, s.read_count, s.expires_at AS share_expires_at, ' .
            '       n.state AS node_state, n.expires_at AS node_expires_at, n.wrapped_dek ' .
            'FROM shares s ' .
            'INNER JOIN nodes n ON n.id = s.node_id ' .
            'WHERE s.token = :tok LIMIT 1'
        );
        $stmt->execute([':tok' => $cleanToken]);
        $row = $stmt->fetch();

        if ($row === false) {
            throw new ApiException(404, 'SHARE_NOT_FOUND', 'Paylaşım bağlantısı bulunamadı.');
        }

        // Enforce expiry & active state always
        self::assertShareAccessible($row, false);

        // If max_reads is set, strictly require a signed grant issued by POST /api/shares/{token}/grant
        if ($row['max_reads'] !== null && !$hasValidGrant) {
            throw new ApiException(
                403,
                'GRANT_REQUIRED',
                'Okuma limitli paylaşımlar için geçerli indirme yetkisi (grant) gereklidir.'
            );
        }

        $cStmt = $pdo->prepare(
            'SELECT c.id, c.chunk_index, c.byte_offset, c.byte_length, c.plain_length, c.iv, c.frame_crc32, sl.file_path ' .
            'FROM chunks c ' .
            'INNER JOIN slabs sl ON sl.id = c.slab_id ' .
            'WHERE c.node_id = :nid AND c.chunk_index = :idx AND c.state = \'COMMITTED\' LIMIT 1'
        );
        $cStmt->bindValue(':nid', (string) $row['node_id'], PDO::PARAM_LOB);
        $cStmt->bindValue(':idx', $chunkIndex, PDO::PARAM_INT);
        $cStmt->execute();
        $chunkRow = $cStmt->fetch();

        if ($chunkRow === false) {
            throw new ApiException(404, 'CHUNK_NOT_FOUND', 'Requested chunk not found.');
        }

        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }

        $rangeHeader = isset($_SERVER['HTTP_RANGE']) && is_string($_SERVER['HTTP_RANGE'])
            ? $_SERVER['HTTP_RANGE']
            : null;

        SlabManager::streamChunkHttp($chunkRow, $rangeHeader);
    }

    /**
     * @return list<array<string, mixed>>
     */
    private static function fetchCommittedChunks(PDO $pdo, string $nodeIdRaw): array
    {
        $cStmt = $pdo->prepare(
            'SELECT chunk_index, plain_length, byte_length, iv, frame_crc32 ' .
            'FROM chunks WHERE node_id = :nid AND state = \'COMMITTED\' ORDER BY chunk_index ASC'
        );
        $cStmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
        $cStmt->execute();

        $chunks = [];
        foreach ($cStmt->fetchAll() as $c) {
            $plainLen = (int) $c['plain_length'];
            $storedLen = FrameCodec::storedPayloadLengthFromFrame((int) $c['byte_length']);
            $chunks[] = [
                'index' => (int) $c['chunk_index'],
                'plain_length' => $plainLen,
                'stored_length' => $storedLen,
                'cipher_length' => FrameCodec::cipherWithTagLength($storedLen),
                'compressed' => $storedLen < $plainLen,
                'iv' => base64_encode((string) $c['iv']),
                'crc32c' => sprintf('%08x', (int) $c['frame_crc32']),
            ];
        }
        return $chunks;
    }

    private static function validateToken(string $token): string
    {
        $clean = strtolower(trim($token));
        if (!preg_match('/^[0-9a-f]{32}$/', $clean)) {
            throw new ApiException(404, 'SHARE_NOT_FOUND', 'Invalid share token.');
        }
        return $clean;
    }

    private static function enforcePublicRateLimit(string $bucket = 'public_share', int $max = 60): void
    {
        $ip = Auth::clientIp();
        $limit = Auth::checkRateLimit($bucket, $ip, $max, 900, true);
        if (!$limit['allowed']) {
            throw new ApiException(
                429,
                'RATE_LIMITED',
                'Too many share requests. Please wait before retrying.',
                ['retry_after' => $limit['retry_after']]
            );
        }
    }

    /**
     * @param array<string, mixed> $row
     */
    private static function assertShareAccessible(array $row, bool $checkReadQuota): void
    {
        if ($row['node_state'] !== 'ACTIVE' || $row['wrapped_dek'] === null) {
            throw new ApiException(410, 'NODE_UNAVAILABLE', 'Paylaşılan dosya artık mevcut değil.');
        }

        $now = time();
        if ($row['share_expires_at'] !== null && strtotime((string) $row['share_expires_at'] . ' UTC') <= $now) {
            throw new ApiException(410, 'SHARE_EXPIRED', 'Bu paylaşım bağlantısının süresi doldu.');
        }
        if ($row['node_expires_at'] !== null && strtotime((string) $row['node_expires_at'] . ' UTC') <= $now) {
            throw new ApiException(410, 'NODE_EXPIRED', 'Paylaşılan dosyanın TTL süresi doldu.');
        }

        if ($checkReadQuota && $row['max_reads'] !== null && (int) $row['read_count'] >= (int) $row['max_reads']) {
            throw new ApiException(410, 'SHARE_EXHAUSTED', 'Bu paylaşım bağlantısı maksimum okuma limitine ulaştı.');
        }
    }

    private static function getOrCreateGrantSecret(): string
    {
        // Prefer out-of-DB key from .env (keeps HMAC signing secret out of MySQL dumps)
        $envSecret = Env::get('APP_SHARE_HMAC_KEY');
        if ($envSecret !== null && preg_match('/^[0-9a-fA-F]{64,}$/', $envSecret) === 1) {
            return strtolower($envSecret);
        }

        // Check existing DB fallback before atomic INSERT IGNORE
        $existing = Connection::getMetric('share_grant_hmac_secret');
        if ($existing !== null && strlen($existing) >= 64) {
            return $existing;
        }

        $pdo = Connection::get();
        $candidate = bin2hex(random_bytes(32));
        $stmt = $pdo->prepare(
            'INSERT IGNORE INTO system_metrics (metric_key, metric_value, updated_at) ' .
            'VALUES (\'share_grant_hmac_secret\', :val, UTC_TIMESTAMP())'
        );
        $stmt->execute([':val' => $candidate]);
        return (string) (Connection::getMetric('share_grant_hmac_secret') ?? $candidate);
    }

    public static function issueDownloadGrant(string $token, int $readNum): string
    {
        $exp = time() + self::GRANT_TTL_SECONDS;
        $secret = self::getOrCreateGrantSecret();
        $payload = "{$exp}.{$readNum}";
        $sig = hash_hmac('sha256', "{$token}|{$payload}", $secret);
        return "{$payload}.{$sig}";
    }

    public static function verifyDownloadGrant(string $token, string $grant): bool
    {
        $parts = explode('.', $grant);
        if (count($parts) !== 3) {
            return false;
        }
        [$expStr, $readStr, $sig] = $parts;
        if (!ctype_digit($expStr) || !ctype_digit($readStr) || !preg_match('/^[0-9a-f]{64}$/', $sig)) {
            return false;
        }
        if ((int) $expStr < time()) {
            return false;
        }
        $envSecret = Env::get('APP_SHARE_HMAC_KEY');
        $secret = ($envSecret !== null && preg_match('/^[0-9a-fA-F]{64,}$/', $envSecret) === 1)
            ? strtolower($envSecret)
            : Connection::getMetric('share_grant_hmac_secret');
        if ($secret === null || strlen($secret) < 64) {
            return false;
        }
        $expected = hash_hmac('sha256', "{$token}|{$expStr}.{$readStr}", $secret);
        return hash_equals($expected, $sig);
    }
}
