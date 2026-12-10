<?php

declare(strict_types=1);

namespace VaultX\Controllers;

use DateTimeImmutable;
use DateTimeZone;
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

final class UploadController
{
    private const int MAX_ENC_META_BYTES = 2 * 1024 * 1024; // 2 MB (JSON + encrypted thumbnail)

    /**
     * POST /api/upload/init
     * Initiates a new upload or idempotently resumes an existing UPLOADING node by file_fingerprint.
     */
    public function init(): never
    {
        $auth = Auth::requireAuth();
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $chunkSize = Env::chunkSizeBytes();
        $maxFileSize = Env::maxFileSizeBytes();

        $totalSize = filter_var($body['total_size'] ?? null, FILTER_VALIDATE_INT);
        if ($totalSize === false || $totalSize < 0 || $totalSize > $maxFileSize) {
            throw new ApiException(
                422,
                'VALIDATION_ERROR',
                "total_size must be an integer between 0 and {$maxFileSize} bytes."
            );
        }

        // Exact integer ceiling division (avoids float precision loss on huge files)
        $expectedChunks = $totalSize === 0 ? 0 : (intdiv($totalSize - 1, $chunkSize) + 1);
        $totalChunks = isset($body['total_chunks'])
            ? filter_var($body['total_chunks'], FILTER_VALIDATE_INT)
            : $expectedChunks;

        if ($totalChunks === false || $totalChunks !== $expectedChunks) {
            throw new ApiException(
                422,
                'VALIDATION_ERROR',
                "total_chunks ({$totalChunks}) does not match expected chunk count ({$expectedChunks}) for chunk_size={$chunkSize}."
            );
        }

        $fingerprint = is_string($body['file_fingerprint'] ?? null) ? strtolower(trim($body['file_fingerprint'])) : '';
        if (!preg_match('/^[0-9a-f]{64}$/', $fingerprint)) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'file_fingerprint must be a 64-character hex SHA-256 hash.');
        }

        $parentIdRaw = null;
        if (isset($body['parent_id']) && $body['parent_id'] !== null && $body['parent_id'] !== '') {
            $parentIdRaw = Uuid::fromString($body['parent_id'], 'parent_id');
        }

        $encMeta = Http::decodeBase64Strict($body['enc_meta'] ?? null, 'enc_meta', 16, self::MAX_ENC_META_BYTES);
        $metaIv = Http::decodeBase64Strict($body['meta_iv'] ?? null, 'meta_iv', 12, 12);
        $wrappedDek = Http::decodeBase64Strict($body['wrapped_dek'] ?? null, 'wrapped_dek', 16, 128);
        $expiresAtSql = self::parseOptionalFutureUtc($body['expires_at'] ?? null);

        $resumeNodeIdRaw = null;
        if (isset($body['resume_node_id']) && $body['resume_node_id'] !== null && $body['resume_node_id'] !== '') {
            $resumeNodeIdRaw = Uuid::fromString($body['resume_node_id'], 'resume_node_id');
        }

        $tier = SlabManager::determineTier($totalSize);

        $result = Connection::transaction(static function (PDO $pdo) use (
            $auth,
            $parentIdRaw,
            $totalSize,
            $totalChunks,
            $fingerprint,
            $encMeta,
            $metaIv,
            $wrappedDek,
            $expiresAtSql,
            $resumeNodeIdRaw
        ): array {
            // Verify target parent folder exists, belongs to user, and is ACTIVE
            if ($parentIdRaw !== null) {
                $pStmt = $pdo->prepare(
                    'SELECT id FROM nodes ' .
                    'WHERE id = :pid AND user_id = :uid AND node_type = \'FOLDER\' AND state = \'ACTIVE\' ' .
                    'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) LIMIT 1'
                );
                $pStmt->bindValue(':pid', $parentIdRaw, PDO::PARAM_LOB);
                $pStmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                $pStmt->execute();
                if ($pStmt->fetch() === false) {
                    throw new ApiException(404, 'PARENT_NOT_FOUND', 'Target parent folder does not exist or is inactive.');
                }
            }

            // 1. Attempt idempotent resume lookup
            $existing = false;
            if ($resumeNodeIdRaw !== null) {
                $rStmt = $pdo->prepare(
                    'SELECT id, parent_id, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, expires_at ' .
                    'FROM nodes ' .
                    'WHERE id = :nid AND user_id = :uid AND node_type = \'FILE\' AND state = \'UPLOADING\' ' .
                    'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) LIMIT 1 FOR UPDATE'
                );
                $rStmt->bindValue(':nid', $resumeNodeIdRaw, PDO::PARAM_LOB);
                $rStmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                $rStmt->execute();
                $existing = $rStmt->fetch();
            } else {
                if ($parentIdRaw === null) {
                    $rStmt = $pdo->prepare(
                        'SELECT id, parent_id, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, expires_at ' .
                        'FROM nodes ' .
                        'WHERE user_id = :uid AND file_fingerprint = :fp AND parent_id IS NULL ' .
                        'AND total_size = :tsize AND total_chunks = :tchunks AND node_type = \'FILE\' AND state = \'UPLOADING\' ' .
                        'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) ' .
                        'ORDER BY created_at DESC LIMIT 1 FOR UPDATE'
                    );
                } else {
                    $rStmt = $pdo->prepare(
                        'SELECT id, parent_id, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, expires_at ' .
                        'FROM nodes ' .
                        'WHERE user_id = :uid AND file_fingerprint = :fp AND parent_id = :pid ' .
                        'AND total_size = :tsize AND total_chunks = :tchunks AND node_type = \'FILE\' AND state = \'UPLOADING\' ' .
                        'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) ' .
                        'ORDER BY created_at DESC LIMIT 1 FOR UPDATE'
                    );
                    $rStmt->bindValue(':pid', $parentIdRaw, PDO::PARAM_LOB);
                }

                $rStmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                $rStmt->bindValue(':fp', $fingerprint, PDO::PARAM_STR);
                $rStmt->bindValue(':tsize', $totalSize, PDO::PARAM_INT);
                $rStmt->bindValue(':tchunks', $totalChunks, PDO::PARAM_INT);
                $rStmt->execute();
                $existing = $rStmt->fetch();
            }

            if ($existing !== false) {
                $cStmt = $pdo->prepare(
                    'SELECT chunk_index FROM chunks ' .
                    'WHERE node_id = :nid AND state = \'COMMITTED\' ORDER BY chunk_index ASC'
                );
                $cStmt->bindValue(':nid', (string) $existing['id'], PDO::PARAM_LOB);
                $cStmt->execute();
                $committed = array_map(static fn (array $r): int => (int) $r['chunk_index'], $cStmt->fetchAll());

                return [
                    'resumed' => true,
                    'node_id' => Uuid::toString((string) $existing['id']),
                    'wrapped_dek' => base64_encode((string) $existing['wrapped_dek']),
                    'meta_iv' => base64_encode((string) $existing['meta_iv']),
                    'committed_chunks' => $committed,
                    'total_size' => (int) $existing['total_size'],
                    'total_chunks' => (int) $existing['total_chunks'],
                ];
            }

            // 2. Create fresh UPLOADING node
            $nodeIdRaw = Uuid::v7Bytes();
            $ins = $pdo->prepare(
                'INSERT INTO nodes ' .
                '(id, user_id, parent_id, node_type, file_fingerprint, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, state, expires_at) ' .
                'VALUES (:id, :uid, :pid, \'FILE\', :fp, :tsize, :tchunks, :enc_meta, :meta_iv, :wdek, \'UPLOADING\', :exp)'
            );
            $ins->bindValue(':id', $nodeIdRaw, PDO::PARAM_LOB);
            $ins->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            if ($parentIdRaw === null) {
                $ins->bindValue(':pid', null, PDO::PARAM_NULL);
            } else {
                $ins->bindValue(':pid', $parentIdRaw, PDO::PARAM_LOB);
            }
            $ins->bindValue(':fp', $fingerprint, PDO::PARAM_STR);
            $ins->bindValue(':tsize', $totalSize, PDO::PARAM_INT);
            $ins->bindValue(':tchunks', $totalChunks, PDO::PARAM_INT);
            $ins->bindValue(':enc_meta', $encMeta, PDO::PARAM_LOB);
            $ins->bindValue(':meta_iv', $metaIv, PDO::PARAM_LOB);
            $ins->bindValue(':wdek', $wrappedDek, PDO::PARAM_LOB);
            if ($expiresAtSql === null) {
                $ins->bindValue(':exp', null, PDO::PARAM_NULL);
            } else {
                $ins->bindValue(':exp', $expiresAtSql, PDO::PARAM_STR);
            }
            $ins->execute();

            return [
                'resumed' => false,
                'node_id' => Uuid::toString($nodeIdRaw),
                'wrapped_dek' => base64_encode($wrappedDek),
                'meta_iv' => base64_encode($metaIv),
                'committed_chunks' => [],
                'total_size' => $totalSize,
                'total_chunks' => $totalChunks,
            ];
        });

        Http::json([
            'resumed' => $result['resumed'],
            'node_id' => $result['node_id'],
            'tier' => $tier,
            'chunk_size' => $chunkSize,
            'total_size' => $result['total_size'],
            'total_chunks' => $result['total_chunks'],
            'wrapped_dek' => $result['wrapped_dek'],
            'meta_iv' => $result['meta_iv'],
            'committed_chunks' => $result['committed_chunks'],
        ], $result['resumed'] ? 200 : 201);
    }

    /**
     * GET /api/upload/status/{nodeId}
     * Returns current resume state and committed chunk indices for an in-progress upload.
     */
    public function status(string $nodeIdStr): never
    {
        $auth = Auth::requireAuth();
        $nodeIdRaw = Uuid::fromString($nodeIdStr, 'node_id');

        $pdo = Connection::get();
        $stmt = $pdo->prepare(
            'SELECT id, state, total_size, total_chunks, wrapped_dek, meta_iv, expires_at ' .
            'FROM nodes WHERE id = :nid AND user_id = :uid AND node_type = \'FILE\' LIMIT 1'
        );
        $stmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
        $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
        $stmt->execute();
        $node = $stmt->fetch();

        if ($node === false) {
            throw new ApiException(404, 'NODE_NOT_FOUND', 'Upload session not found.');
        }

        $cStmt = $pdo->prepare(
            'SELECT chunk_index FROM chunks WHERE node_id = :nid AND state = \'COMMITTED\' ORDER BY chunk_index ASC'
        );
        $cStmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
        $cStmt->execute();
        $committed = array_map(static fn (array $r): int => (int) $r['chunk_index'], $cStmt->fetchAll());

        Http::json([
            'node_id' => Uuid::toString((string) $node['id']),
            'state' => (string) $node['state'],
            'total_size' => (int) $node['total_size'],
            'total_chunks' => (int) $node['total_chunks'],
            'chunk_size' => Env::chunkSizeBytes(),
            'wrapped_dek' => $node['wrapped_dek'] !== null ? base64_encode((string) $node['wrapped_dek']) : null,
            'meta_iv' => base64_encode((string) $node['meta_iv']),
            'committed_chunks' => $committed,
            'expires_at' => $node['expires_at'],
        ]);
    }

    /**
     * PUT /api/upload/chunk
     * Streams a single encrypted chunk (ciphertext || 16B GCM tag) directly into a .vpack slab
     * via Two-Phase Append-Commit in 64 KB buffers (< 16 MB PHP RAM).
     *
     * Required headers:
     *   X-CSRF-Token: <csrf>
     *   X-Node-Id: <uuid>
     *   X-Chunk-Index: <0..total_chunks-1>
     *   X-Chunk-IV: <base64 of 12-byte IV>
     *   X-Plain-Length: <plain chunk bytes>
     */
    public function chunk(): never
    {
        $auth = Auth::requireAuth();
        Csrf::verifyOrFail();

        // Release PHP session file lock before streaming 16 MB so concurrency=2 uploads run truly in parallel
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }

        $nodeIdRaw = Uuid::fromString($_SERVER['HTTP_X_NODE_ID'] ?? null, 'X-Node-Id');
        $chunkIndex = filter_var($_SERVER['HTTP_X_CHUNK_INDEX'] ?? null, FILTER_VALIDATE_INT);
        $plainLength = filter_var($_SERVER['HTTP_X_PLAIN_LENGTH'] ?? null, FILTER_VALIDATE_INT);
        $ivRaw12 = Http::decodeBase64Strict($_SERVER['HTTP_X_CHUNK_IV'] ?? null, 'X-Chunk-IV', 12, 12);
        $isCompressed = (($_SERVER['HTTP_X_CHUNK_COMPRESSED'] ?? '0') === '1');
        $storedLengthRaw = $_SERVER['HTTP_X_STORED_LENGTH'] ?? null;

        $chunkSize = Env::chunkSizeBytes();
        if ($chunkIndex === false || $chunkIndex < 0) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'Header X-Chunk-Index must be a non-negative integer.');
        }
        if ($plainLength === false || $plainLength <= 0 || $plainLength > $chunkSize) {
            throw new ApiException(
                422,
                'VALIDATION_ERROR',
                "Header X-Plain-Length must be between 1 and {$chunkSize} bytes."
            );
        }

        if ($isCompressed) {
            $storedLength = filter_var($storedLengthRaw, FILTER_VALIDATE_INT);
            if ($storedLength === false || $storedLength <= 0 || $storedLength >= $plainLength) {
                throw new ApiException(
                    422,
                    'VALIDATION_ERROR',
                    'Compressed chunk X-Stored-Length must be strictly between 1 and X-Plain-Length - 1.'
                );
            }
            $frameFlags = FrameCodec::FLAG_AES_GCM_GZIP;
        } else {
            $storedLength = ($storedLengthRaw !== null && $storedLengthRaw !== '')
                ? filter_var($storedLengthRaw, FILTER_VALIDATE_INT)
                : $plainLength;
            if ($storedLength === false || $storedLength !== $plainLength) {
                throw new ApiException(422, 'VALIDATION_ERROR', 'Uncompressed X-Stored-Length must equal X-Plain-Length.');
            }
            $frameFlags = FrameCodec::FLAG_AES_GCM;
        }

        // Strictly require Content-Length matching X-Stored-Length + 16B GCM tag (blocks 1-byte slab amplification!)
        $expectedBodyBytes = FrameCodec::cipherWithTagLength($storedLength);
        $rawContentLen = $_SERVER['CONTENT_LENGTH'] ?? ($_SERVER['HTTP_CONTENT_LENGTH'] ?? '');
        $declaredLen = filter_var($rawContentLen, FILTER_VALIDATE_INT);
        if ($declaredLen === false || $declaredLen !== $expectedBodyBytes) {
            throw new ApiException(
                422,
                'CONTENT_LENGTH_MISMATCH',
                "Valid Content-Length header equal to X-Stored-Length + 16 ({$expectedBodyBytes}) is required."
            );
        }

        // Verify node ownership, UPLOADING state, chunk bounds, and exact expected chunk plain length
        $pdo = Connection::get();
        $stmt = $pdo->prepare(
            'SELECT total_size, total_chunks, state, expires_at ' .
            'FROM nodes WHERE id = :nid AND user_id = :uid AND node_type = \'FILE\' LIMIT 1'
        );
        $stmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
        $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
        $stmt->execute();
        $node = $stmt->fetch();

        if ($node === false) {
            throw new ApiException(404, 'NODE_NOT_FOUND', 'Upload node not found.');
        }
        if ($node['state'] !== 'UPLOADING') {
            throw new ApiException(409, 'INVALID_NODE_STATE', "Cannot upload chunks to node in state '{$node['state']}'.");
        }
        if ($node['expires_at'] !== null && strtotime((string) $node['expires_at'] . ' UTC') <= time()) {
            throw new ApiException(410, 'NODE_EXPIRED', 'Upload node TTL has already expired.');
        }

        $totalSize = (int) $node['total_size'];
        $totalChunks = (int) $node['total_chunks'];
        if ($chunkIndex >= $totalChunks) {
            throw new ApiException(422, 'CHUNK_OUT_OF_RANGE', "chunk_index {$chunkIndex} exceeds total_chunks {$totalChunks}.");
        }

        $expectedPlainForIndex = ($chunkIndex === $totalChunks - 1)
            ? ($totalSize - ($chunkIndex * $chunkSize))
            : $chunkSize;

        if ($plainLength !== $expectedPlainForIndex) {
            throw new ApiException(
                422,
                'CHUNK_SIZE_MISMATCH',
                "Expected plain_length={$expectedPlainForIndex} for chunk {$chunkIndex}, received {$plainLength}."
            );
        }

        $input = fopen('php://input', 'rb');
        if ($input === false) {
            throw new ApiException(500, 'INPUT_STREAM_ERROR', 'Unable to open request input stream.');
        }

        try {
            $res = SlabManager::uploadChunkTwoPhase(
                $nodeIdRaw,
                $totalSize,
                $chunkIndex,
                $plainLength,
                $ivRaw12,
                $input,
                $storedLength,
                $frameFlags
            );
        } finally {
            fclose($input);
        }

        Http::json([
            'ok' => true,
            'node_id' => Uuid::toString($nodeIdRaw),
            'chunk_index' => $chunkIndex,
            'chunk_id' => $res['chunk_id'],
            'slab_id' => $res['slab_id'],
            'plain_length' => $plainLength,
            'stored_length' => $storedLength,
            'compressed' => $isCompressed,
            'byte_length' => $res['byte_length'],
            'crc32c' => sprintf('%08x', $res['crc32c']),
            'already_committed' => $res['already_committed'],
        ]);
    }

    /**
     * POST /api/upload/complete
     * Verifies all chunks 0..total_chunks-1 are COMMITTED and atomically promotes node to ACTIVE.
     */
    public function complete(): never
    {
        $auth = Auth::requireAuth();
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $nodeIdRaw = Uuid::fromString($body['node_id'] ?? null, 'node_id');

        $updatedMeta = null;
        $updatedMetaIv = null;
        if (isset($body['enc_meta']) && $body['enc_meta'] !== null) {
            $updatedMeta = Http::decodeBase64Strict($body['enc_meta'], 'enc_meta', 16, self::MAX_ENC_META_BYTES);
            $updatedMetaIv = Http::decodeBase64Strict($body['meta_iv'] ?? null, 'meta_iv', 12, 12);
        }

        $nodePayload = Connection::transaction(static function (PDO $pdo) use (
            $auth,
            $nodeIdRaw,
            $updatedMeta,
            $updatedMetaIv
        ): array {
            $stmt = $pdo->prepare(
                'SELECT id, parent_id, node_type, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, state, expires_at, created_at, updated_at ' .
                'FROM nodes WHERE id = :nid AND user_id = :uid AND node_type = \'FILE\' LIMIT 1 FOR UPDATE'
            );
            $stmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $stmt->execute();
            $node = $stmt->fetch();

            if ($node === false) {
                throw new ApiException(404, 'NODE_NOT_FOUND', 'Upload node not found.');
            }

            if ($node['state'] === 'ACTIVE') {
                return $node;
            }

            if ($node['state'] !== 'UPLOADING') {
                throw new ApiException(409, 'INVALID_NODE_STATE', "Cannot complete node in state '{$node['state']}'.");
            }

            $totalSize = (int) $node['total_size'];
            $totalChunks = (int) $node['total_chunks'];

            // Verify every chunk 0..total_chunks-1 is COMMITTED and byte sum matches total_size
            $verifyStmt = $pdo->prepare(
                'SELECT COUNT(*) AS cnt, COALESCE(SUM(plain_length), 0) AS plain_sum ' .
                'FROM chunks WHERE node_id = :nid AND state = \'COMMITTED\''
            );
            $verifyStmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $verifyStmt->execute();
            $agg = $verifyStmt->fetch();

            $committedCount = (int) ($agg['cnt'] ?? 0);
            $committedSum = (int) ($agg['plain_sum'] ?? 0);

            if ($committedCount !== $totalChunks || $committedSum !== $totalSize) {
                throw new ApiException(
                    409,
                    'INCOMPLETE_UPLOAD',
                    'Cannot complete upload: missing or uncommitted chunks.',
                    [
                        'expected_chunks' => $totalChunks,
                        'committed_chunks' => $committedCount,
                        'expected_size' => $totalSize,
                        'committed_size' => $committedSum,
                    ]
                );
            }

            // Re-verify parent folder is still ACTIVE & unexpired; if trashed mid-upload, rescue file to root
            $resetParentToRoot = false;
            if ($node['parent_id'] !== null) {
                $pChk = $pdo->prepare(
                    'SELECT id FROM nodes ' .
                    'WHERE id = :pid AND user_id = :uid AND node_type = \'FOLDER\' AND state = \'ACTIVE\' ' .
                    'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) LIMIT 1'
                );
                $pChk->bindValue(':pid', (string) $node['parent_id'], PDO::PARAM_LOB);
                $pChk->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                $pChk->execute();
                if ($pChk->fetch() === false) {
                    $resetParentToRoot = true;
                    $node['parent_id'] = null;
                }
            }

            $parentSql = $resetParentToRoot ? ', parent_id = NULL' : '';
            if ($updatedMeta !== null && $updatedMetaIv !== null) {
                $upd = $pdo->prepare(
                    "UPDATE nodes SET state = 'ACTIVE', file_fingerprint = NULL{$parentSql}, enc_meta = :meta, meta_iv = :iv WHERE id = :nid"
                );
                $upd->bindValue(':meta', $updatedMeta, PDO::PARAM_LOB);
                $upd->bindValue(':iv', $updatedMetaIv, PDO::PARAM_LOB);
                $upd->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
                $upd->execute();
                $node['enc_meta'] = $updatedMeta;
                $node['meta_iv'] = $updatedMetaIv;
            } else {
                $upd = $pdo->prepare("UPDATE nodes SET state = 'ACTIVE', file_fingerprint = NULL{$parentSql} WHERE id = :nid");
                $upd->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
                $upd->execute();
            }

            if (SlabManager::determineTier($totalSize) === 2) {
                SlabManager::sealTier2SlabForNode($pdo, $nodeIdRaw);
            }

            $node['state'] = 'ACTIVE';
            return $node;
        });

        Http::json([
            'ok' => true,
            'node' => NodeController::formatNode($nodePayload),
        ]);
    }

    /**
     * DELETE /api/upload/{nodeId}
     * Cancels an in-progress upload, crypto-shreds its DEK, marks chunks DEAD, and unlinks Tier 2 container.
     */
    public function abort(string $nodeIdStr): never
    {
        $auth = Auth::requireAuth();
        Csrf::verifyOrFail();

        // Release PHP session file lock before streaming 16 MB so concurrency=2 uploads run truly in parallel
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
        $nodeIdRaw = Uuid::fromString($nodeIdStr, 'node_id');

        $tier2ToUnlink = Connection::transaction(static function (PDO $pdo) use ($auth, $nodeIdRaw): array {
            $stmt = $pdo->prepare(
                'SELECT state FROM nodes WHERE id = :nid AND user_id = :uid AND node_type = \'FILE\' LIMIT 1 FOR UPDATE'
            );
            $stmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $stmt->execute();
            $row = $stmt->fetch();

            if ($row === false) {
                throw new ApiException(404, 'NODE_NOT_FOUND', 'Upload node not found.');
            }
            if ($row['state'] !== 'UPLOADING') {
                throw new ApiException(409, 'INVALID_NODE_STATE', 'Only UPLOADING nodes can be aborted via this endpoint.');
            }

            return SlabManager::cryptoShredNodesInTransaction($pdo, [$nodeIdRaw], 'DELETED');
        });

        SlabManager::unlinkSlabFiles($tier2ToUnlink);

        Http::json(['ok' => true]);
    }

    public static function parseOptionalFutureUtc(mixed $raw): ?string
    {
        if ($raw === null || $raw === '') {
            return null;
        }
        if (!is_string($raw)) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'expires_at must be an ISO-8601 UTC datetime string or null.');
        }

        try {
            $dt = (new DateTimeImmutable($raw))->setTimezone(new DateTimeZone('UTC'));
        } catch (\Throwable) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'Invalid expires_at datetime format.');
        }

        if ($dt->getTimestamp() <= time()) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'expires_at must be in the future.');
        }

        return $dt->format('Y-m-d H:i:s');
    }
}
