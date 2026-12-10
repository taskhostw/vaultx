<?php

declare(strict_types=1);

namespace VaultX\Storage;

use PDO;
use RuntimeException;
use Throwable;
use VaultX\Config\Env;
use VaultX\Database\Connection;
use VaultX\Http\ApiException;
use VaultX\Http\Http;
use VaultX\Support\Uuid;

/**
 * Two-Tier Packfile (.vpack) Slab Manager & Two-Phase Append-Commit Engine.
 *
 * Tier 1 (< 64 MB): Append-only shared slabs up to SLAB_MAX_SIZE (256-512 MB).
 * Tier 2 (>= 64 MB): Dedicated 1-file = 1-inode .vpack container per large file; O(1) unlink on delete.
 */
final class SlabManager
{
    public static function determineTier(int $totalFileSize): int
    {
        return $totalFileSize >= Env::tier2ThresholdBytes() ? 2 : 1;
    }

    /**
     * Resolve a DB-stored relative slab path safely under Env::slabsPath().
     */
    public static function resolveSlabPath(string $relativePath): string
    {
        $normalized = str_replace('\\', '/', ltrim($relativePath, '/\\'));
        if ($normalized === '' || str_contains($normalized, '..') || str_contains($normalized, "\0")) {
            throw new RuntimeException('Invalid slab relative path.');
        }
        if (!preg_match('#^(t1|t2)/[a-zA-Z0-9._-]+\.vpack$#', $normalized)) {
            throw new RuntimeException('Slab path violates naming policy.');
        }

        return Env::slabsPath() . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $normalized);
    }

    /**
     * Create a new physical .vpack slab file with its 16-byte VPSL header and insert its DB row.
     * Must be invoked inside an active transaction or standalone safe context.
     *
     * @return array<string, mixed>
     */
    public static function createSlab(PDO $pdo, int $tier, ?string $dedicatedNodeIdRaw16 = null): array
    {
        if ($tier !== 1 && $tier !== 2) {
            throw new RuntimeException('Tier must be 1 or 2.');
        }

        $relPath = $tier === 2 && $dedicatedNodeIdRaw16 !== null
            ? 't2/node_' . bin2hex($dedicatedNodeIdRaw16) . '.vpack'
            : 't1/slab_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(6)) . '.vpack';

        $stmt = $pdo->prepare(
            'INSERT INTO slabs (tier, file_path, write_cursor, live_bytes, dead_bytes, state) ' .
            'VALUES (:tier, :path, :cursor, 0, 0, \'ACTIVE\')'
        );
        $stmt->execute([
            ':tier' => $tier,
            ':path' => $relPath,
            ':cursor' => Env::SLAB_HEADER_SIZE,
        ]);

        $slabId = (int) $pdo->lastInsertId();
        self::initializeSlabFile($slabId, $tier, $relPath);

        return [
            'id' => $slabId,
            'tier' => $tier,
            'file_path' => $relPath,
            'write_cursor' => Env::SLAB_HEADER_SIZE,
            'live_bytes' => 0,
            'dead_bytes' => 0,
            'state' => 'ACTIVE',
        ];
    }

    /**
     * Create and initialize the physical .vpack file with its 16-byte VPSL header.
     */
    public static function initializeSlabFile(int $slabId, int $tier, string $relativePath): void
    {
        $absPath = self::resolveSlabPath($relativePath);
        $dir = dirname($absPath);
        if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
            throw new RuntimeException("Unable to create slab directory: {$dir}");
        }

        $fp = fopen($absPath, 'c+b');
        if ($fp === false) {
            throw new RuntimeException("Unable to create slab file: {$absPath}");
        }

        try {
            if (!flock($fp, LOCK_EX)) {
                throw new RuntimeException("Unable to lock new slab file: {$absPath}");
            }
            $stat = fstat($fp);
            $size = is_array($stat) ? (int) $stat['size'] : 0;
            if ($size < Env::SLAB_HEADER_SIZE) {
                rewind($fp);
                FrameCodec::writeAll($fp, FrameCodec::buildSlabHeader($slabId, $tier));
                fflush($fp);
            }
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
    }

    /**
     * Execute full Two-Phase Append-Commit for a single encrypted chunk upload:
     *   Phase 1 (SQL TX 1 < 2ms): Lock slab, advance write_cursor, persist PENDING chunk row, COMMIT.
     *   Phase 2 (Lock-free Disk I/O): Stream 64KB chunks directly to byte_offset + compute CRC32C.
     *   Phase 3 (SQL TX 2 < 2ms): Atomically mark chunk COMMITTED, store CRC32C, increment slab.live_bytes.
     *
     * @param resource $inputStream Readable stream supplying (plainLength + 16) bytes
     * @return array{chunk_id: string, slab_id: int, byte_offset: int, byte_length: int, crc32c: int, already_committed: bool}
     */
    public static function uploadChunkTwoPhase(
        string $nodeIdRaw16,
        int $totalFileSize,
        int $chunkIndex,
        int $plainLength,
        string $ivRaw12,
        $inputStream,
        ?int $storedLength = null,
        int $frameFlags = FrameCodec::FLAG_AES_GCM
    ): array {
        $effectiveStoredLen = $storedLength ?? $plainLength;
        $tier = self::determineTier($totalFileSize);
        $frameLength = FrameCodec::frameLengthForStored($effectiveStoredLen);

        // --- PHASE 1: Offset Reservation (short SQL TX 1) ---
        $reservation = Connection::transactionWithRetry(
            static function (PDO $pdo) use ($nodeIdRaw16, $tier, $chunkIndex, $plainLength, $frameLength, $ivRaw12): array {
                // Lock parent node row to eliminate TOCTOU race with concurrent DELETE / abort / complete!
                $nStmt = $pdo->prepare(
                    'SELECT state, expires_at FROM nodes WHERE id = :nid LIMIT 1 FOR UPDATE'
                );
                $nStmt->bindValue(':nid', $nodeIdRaw16, PDO::PARAM_LOB);
                $nStmt->execute();
                $nRow = $nStmt->fetch();
                if ($nRow === false || $nRow['state'] !== 'UPLOADING') {
                    throw new ApiException(409, 'INVALID_NODE_STATE', 'Upload node is no longer in UPLOADING state.');
                }
                if ($nRow['expires_at'] !== null && strtotime((string) $nRow['expires_at'] . ' UTC') <= time()) {
                    throw new ApiException(410, 'NODE_EXPIRED', 'Upload node TTL has expired.');
                }

                // Check if this (node_id, chunk_index) already exists
                $existingStmt = $pdo->prepare(
                    'SELECT id, slab_id, byte_offset, byte_length, frame_crc32, state ' .
                    'FROM chunks WHERE node_id = :node_id AND chunk_index = :idx LIMIT 1 FOR UPDATE'
                );
                $existingStmt->bindValue(':node_id', $nodeIdRaw16, PDO::PARAM_LOB);
                $existingStmt->bindValue(':idx', $chunkIndex, PDO::PARAM_INT);
                $existingStmt->execute();
                $existing = $existingStmt->fetch();

                if ($existing !== false && $existing['state'] === 'COMMITTED') {
                    return [
                        'already_committed' => true,
                        'chunk_id' => (string) $existing['id'],
                        'slab_id' => (int) $existing['slab_id'],
                        'byte_offset' => (int) $existing['byte_offset'],
                        'byte_length' => (int) $existing['byte_length'],
                        'crc32c' => (int) $existing['frame_crc32'],
                        'file_path' => '',
                    ];
                }

                // If an earlier attempt left a PENDING row, account its wasted space as dead_bytes before retrying
                if ($existing !== false && $existing['state'] === 'PENDING') {
                    $deadUpd = $pdo->prepare('UPDATE slabs SET dead_bytes = dead_bytes + :len WHERE id = :sid');
                    $deadUpd->execute([
                        ':len' => (int) $existing['byte_length'],
                        ':sid' => (int) $existing['slab_id'],
                    ]);
                }

                $slab = self::acquireWritableSlabForUpdate($pdo, $tier, $frameLength, $nodeIdRaw16);
                $slabId = (int) $slab['id'];
                $byteOffset = (int) $slab['write_cursor'];
                $newCursor = $byteOffset + $frameLength;

                // Advance write_cursor immediately; seal Tier 1 slab if it now reaches ceiling
                $shouldSeal = $tier === 1 && $newCursor >= Env::slabMaxSizeBytes();
                $updSlab = $pdo->prepare(
                    'UPDATE slabs SET write_cursor = :cursor, state = :state WHERE id = :id'
                );
                $updSlab->execute([
                    ':cursor' => $newCursor,
                    ':state' => $shouldSeal ? 'SEALED' : 'ACTIVE',
                    ':id' => $slabId,
                ]);

                $chunkIdRaw16 = Uuid::v7Bytes();

                if ($existing !== false) {
                    // Replace old PENDING / DEAD chunk slot cleanly while preserving uq_node_chunk
                    $updChunk = $pdo->prepare(
                        'UPDATE chunks ' .
                        'SET id = :new_id, slab_id = :slab_id, byte_offset = :off, byte_length = :len, ' .
                        'plain_length = :plain, iv = :iv, frame_crc32 = 0, state = \'PENDING\', created_at = UTC_TIMESTAMP() ' .
                        'WHERE node_id = :node_id AND chunk_index = :idx'
                    );
                    $updChunk->bindValue(':new_id', $chunkIdRaw16, PDO::PARAM_LOB);
                    $updChunk->bindValue(':slab_id', $slabId, PDO::PARAM_INT);
                    $updChunk->bindValue(':off', $byteOffset, PDO::PARAM_INT);
                    $updChunk->bindValue(':len', $frameLength, PDO::PARAM_INT);
                    $updChunk->bindValue(':plain', $plainLength, PDO::PARAM_INT);
                    $updChunk->bindValue(':iv', $ivRaw12, PDO::PARAM_LOB);
                    $updChunk->bindValue(':node_id', $nodeIdRaw16, PDO::PARAM_LOB);
                    $updChunk->bindValue(':idx', $chunkIndex, PDO::PARAM_INT);
                    $updChunk->execute();
                } else {
                    $insChunk = $pdo->prepare(
                        'INSERT INTO chunks ' .
                        '(id, node_id, chunk_index, slab_id, byte_offset, byte_length, plain_length, iv, frame_crc32, state) ' .
                        'VALUES (:id, :node_id, :idx, :slab_id, :off, :len, :plain, :iv, 0, \'PENDING\')'
                    );
                    $insChunk->bindValue(':id', $chunkIdRaw16, PDO::PARAM_LOB);
                    $insChunk->bindValue(':node_id', $nodeIdRaw16, PDO::PARAM_LOB);
                    $insChunk->bindValue(':idx', $chunkIndex, PDO::PARAM_INT);
                    $insChunk->bindValue(':slab_id', $slabId, PDO::PARAM_INT);
                    $insChunk->bindValue(':off', $byteOffset, PDO::PARAM_INT);
                    $insChunk->bindValue(':len', $frameLength, PDO::PARAM_INT);
                    $insChunk->bindValue(':plain', $plainLength, PDO::PARAM_INT);
                    $insChunk->bindValue(':iv', $ivRaw12, PDO::PARAM_LOB);
                    $insChunk->execute();
                }

                return [
                    'already_committed' => false,
                    'chunk_id' => $chunkIdRaw16,
                    'slab_id' => $slabId,
                    'byte_offset' => $byteOffset,
                    'byte_length' => $frameLength,
                    'crc32c' => 0,
                    'file_path' => (string) $slab['file_path'],
                ];
            }
        );

        if ($reservation['already_committed']) {
            // Drain nothing, return idempotent success
            return [
                'chunk_id' => Uuid::toString($reservation['chunk_id']),
                'slab_id' => $reservation['slab_id'],
                'byte_offset' => $reservation['byte_offset'],
                'byte_length' => $reservation['byte_length'],
                'crc32c' => $reservation['crc32c'],
                'already_committed' => true,
            ];
        }

        // --- PHASE 2: Lock-Free 64 KB Streaming Disk Write ---
        $absPath = self::resolveSlabPath($reservation['file_path']);
        if (!is_file($absPath)) {
            self::initializeSlabFile($reservation['slab_id'], $tier, $reservation['file_path']);
        }

        $fp = fopen($absPath, 'r+b');
        if ($fp === false) {
            self::markPendingChunkDead($reservation['chunk_id'], $reservation['slab_id'], $frameLength);
            throw new RuntimeException("Unable to open slab for streaming write: {$reservation['file_path']}");
        }

        try {
            $crc32c = FrameCodec::streamWriteFrame(
                $inputStream,
                $fp,
                $reservation['byte_offset'],
                $effectiveStoredLen,
                $reservation['chunk_id'],
                $ivRaw12,
                $frameFlags
            );
        } catch (Throwable $e) {
            fclose($fp);
            self::markPendingChunkDead($reservation['chunk_id'], $reservation['slab_id'], $frameLength);
            throw new ApiException(400, 'CHUNK_WRITE_FAILED', $e->getMessage());
        }
        fclose($fp);

        // --- PHASE 3: Atomic Commit (short SQL TX 2) ---
        Connection::transactionWithRetry(
            static function (PDO $pdo) use ($reservation, $crc32c, $frameLength): void {
                $upd = $pdo->prepare(
                    'UPDATE chunks SET state = \'COMMITTED\', frame_crc32 = :crc ' .
                    'WHERE id = :id AND state = \'PENDING\''
                );
                $upd->bindValue(':crc', $crc32c, PDO::PARAM_INT);
                $upd->bindValue(':id', $reservation['chunk_id'], PDO::PARAM_LOB);
                $upd->execute();

                if ($upd->rowCount() !== 1) {
                    throw new ApiException(
                        409,
                        'CHUNK_STATE_CONFLICT',
                        'Chunk reservation was invalidated or superseded before commit.'
                    );
                }

                $updSlab = $pdo->prepare('UPDATE slabs SET live_bytes = live_bytes + :len WHERE id = :id');
                $updSlab->execute([
                    ':len' => $frameLength,
                    ':id' => $reservation['slab_id'],
                ]);
            }
        );

        return [
            'chunk_id' => Uuid::toString($reservation['chunk_id']),
            'slab_id' => $reservation['slab_id'],
            'byte_offset' => $reservation['byte_offset'],
            'byte_length' => $frameLength,
            'crc32c' => $crc32c,
            'already_committed' => false,
        ];
    }

    /**
     * Lock and return an ACTIVE writable slab for the given tier, creating one if needed.
     *
     * @return array<string, mixed>
     */
    private static function acquireWritableSlabForUpdate(
        PDO $pdo,
        int $tier,
        int $frameLength,
        string $nodeIdRaw16
    ): array {
        if ($tier === 2) {
            $relPath = 't2/node_' . bin2hex($nodeIdRaw16) . '.vpack';
            $stmt = $pdo->prepare('SELECT * FROM slabs WHERE tier = 2 AND file_path = :path LIMIT 1 FOR UPDATE');
            $stmt->execute([':path' => $relPath]);
            $slab = $stmt->fetch();

            if ($slab !== false) {
                if ($slab['state'] !== 'ACTIVE') {
                    throw new ApiException(409, 'SLAB_NOT_WRITABLE', 'Dedicated Tier 2 slab is no longer writable.');
                }
                return $slab;
            }

            return self::createSlab($pdo, 2, $nodeIdRaw16);
        }

        // Tier 1: Find oldest ACTIVE packed slab with room, else seal full ones and create fresh slab
        $maxSize = Env::slabMaxSizeBytes();
        $stmt = $pdo->prepare(
            'SELECT * FROM slabs WHERE tier = 1 AND state = \'ACTIVE\' ORDER BY id ASC LIMIT 1 FOR UPDATE'
        );
        $stmt->execute();
        $slab = $stmt->fetch();

        if ($slab !== false) {
            $cursor = (int) $slab['write_cursor'];
            if ($cursor + $frameLength <= $maxSize || $cursor === Env::SLAB_HEADER_SIZE) {
                return $slab;
            }

            // Seal full slab and roll over to a new ACTIVE slab
            $seal = $pdo->prepare('UPDATE slabs SET state = \'SEALED\' WHERE id = :id');
            $seal->execute([':id' => (int) $slab['id']]);
        }

        return self::createSlab($pdo, 1);
    }

    /**
     * Transition a failed PENDING chunk to DEAD and record wasted slab bytes.
     */
    private static function markPendingChunkDead(string $chunkIdRaw16, int $slabId, int $frameLength): void
    {
        try {
            Connection::transactionWithRetry(static function (PDO $pdo) use ($chunkIdRaw16, $slabId, $frameLength): void {
                $upd = $pdo->prepare('UPDATE chunks SET state = \'DEAD\' WHERE id = :id AND state = \'PENDING\'');
                $upd->bindValue(':id', $chunkIdRaw16, PDO::PARAM_LOB);
                $upd->execute();

                if ($upd->rowCount() === 1) {
                    $slabUpd = $pdo->prepare('UPDATE slabs SET dead_bytes = dead_bytes + :len WHERE id = :sid');
                    $slabUpd->execute([':len' => $frameLength, ':sid' => $slabId]);
                }
            });
        } catch (Throwable $e) {
            Http::log('app', 'warning', 'Failed marking aborted PENDING chunk DEAD', ['error' => $e->getMessage()]);
        }
    }

    /**
     * Seal a Tier 2 dedicated slab once all chunks of the large file are committed.
     */
    public static function sealTier2SlabForNode(PDO $pdo, string $nodeIdRaw16): void
    {
        $relPath = 't2/node_' . bin2hex($nodeIdRaw16) . '.vpack';
        $stmt = $pdo->prepare(
            'UPDATE slabs SET state = \'SEALED\' WHERE tier = 2 AND file_path = :path AND state = \'ACTIVE\''
        );
        $stmt->execute([':path' => $relPath]);
    }

    /**
     * O(1) fseek() streaming read for a committed chunk with optional HTTP Range support (RFC 9110).
     *
     * @param array<string, mixed> $chunkRow Row joined with slabs.file_path
     */
    public static function streamChunkHttp(array $chunkRow, ?string $rangeHeader = null): never
    {
        $absPath = self::resolveSlabPath((string) $chunkRow['file_path']);
        if (!is_file($absPath)) {
            throw new ApiException(500, 'SLAB_MISSING', 'Underlying storage container file is missing.');
        }

        $plainLength = (int) $chunkRow['plain_length'];
        $frameOffset = (int) $chunkRow['byte_offset'];
        $frameLength = (int) $chunkRow['byte_length'];
        $storedPayloadLen = FrameCodec::storedPayloadLengthFromFrame($frameLength);
        $cipherWithTagLen = FrameCodec::cipherWithTagLength($storedPayloadLen);
        $isCompressed = $storedPayloadLen < $plainLength;
        $chunkIdRaw = (string) $chunkRow['id'];
        $ivBase64 = base64_encode((string) $chunkRow['iv']);

        $start = 0;
        $end = $cipherWithTagLen - 1;
        $isPartial = false;

        if ($rangeHeader !== null && trim($rangeHeader) !== '') {
            $parsed = self::parseSingleByteRange($rangeHeader, $cipherWithTagLen);
            if ($parsed === null) {
                if (!headers_sent()) {
                    http_response_code(416);
                    header("Content-Range: bytes */{$cipherWithTagLen}");
                }
                exit;
            }
            [$start, $end] = $parsed;
            $isPartial = true;
        }

        $contentLength = $end - $start + 1;

        $fp = fopen($absPath, 'rb');
        if ($fp === false) {
            throw new ApiException(500, 'SLAB_OPEN_FAILED', 'Unable to open storage container for reading.');
        }

        // Validate 37-byte VPK1 frame header BEFORE emitting HTTP 200/206 headers
        if (fseek($fp, $frameOffset, SEEK_SET) !== 0) {
            fclose($fp);
            throw new ApiException(500, 'SLAB_SEEK_FAILED', 'Unable to seek to chunk frame offset.');
        }
        $hdrBytes = FrameCodec::readExact($fp, FrameCodec::HEADER_SIZE);
        if ($hdrBytes === null) {
            fclose($fp);
            throw new ApiException(500, 'SLAB_FRAME_TRUNCATED', 'Stored VPK1 frame header is truncated.');
        }
        try {
            $parsedHdr = FrameCodec::parseHeader($hdrBytes);
            if ($parsedHdr['frame_length'] !== $frameLength || !hash_equals($chunkIdRaw, $parsedHdr['chunk_id'])) {
                throw new RuntimeException('Stored VPK1 header does not match chunk metadata.');
            }
        } catch (Throwable $e) {
            fclose($fp);
            Http::log('app', 'critical', 'VPK1 frame verification failed before streaming', [
                'path' => $chunkRow['file_path'],
                'offset' => $frameOffset,
                'error' => $e->getMessage(),
            ]);
            throw new ApiException(500, 'SLAB_CORRUPT_FRAME', 'Stored chunk frame integrity check failed.');
        }

        // Disable output buffering so PHP streams 64 KB chunks directly with constant <16MB RAM
        while (ob_get_level() > 0) {
            ob_end_clean();
        }

        if (!headers_sent()) {
            http_response_code($isPartial ? 206 : 200);
            header('Content-Type: application/octet-stream');
            header('Accept-Ranges: bytes');
            header("Content-Length: {$contentLength}");
            if ($isPartial) {
                header("Content-Range: bytes {$start}-{$end}/{$cipherWithTagLen}");
            }
            header('Cache-Control: private, no-store, no-cache');
            header('X-Content-Type-Options: nosniff');
            header('X-Chunk-Index: ' . (int) $chunkRow['chunk_index']);
            header('X-Plain-Length: ' . $plainLength);
            header('X-Stored-Length: ' . $storedPayloadLen);
            header('X-Chunk-Compressed: ' . ($isCompressed ? '1' : '0'));
            header('X-Chunk-IV: ' . $ivBase64);
            header('X-Frame-CRC32C: ' . sprintf('%08x', (int) $chunkRow['frame_crc32']));
            header('Access-Control-Expose-Headers: X-Chunk-Index, X-Plain-Length, X-Stored-Length, X-Chunk-Compressed, X-Chunk-IV, X-Frame-CRC32C, Content-Range');
        }

        $out = fopen('php://output', 'wb');
        try {
            if ($out === false) {
                throw new RuntimeException('Unable to open php://output stream.');
            }
            FrameCodec::streamPayloadRange(
                $fp,
                $frameOffset,
                $frameLength,
                $chunkIdRaw,
                $start,
                $contentLength,
                $out
            );
        } finally {
            if (is_resource($out)) {
                fclose($out);
            }
            fclose($fp);
        }

        exit;
    }

    /**
     * Parse a single HTTP byte range ("bytes=start-end", "bytes=start-", "bytes=-suffix").
     *
     * @return array{0: int, 1: int}|null
     */
    public static function parseSingleByteRange(string $header, int $totalLength): ?array
    {
        if ($totalLength <= 0) {
            return null;
        }
        if (!preg_match('/^bytes=(\d*)-(\d*)$/i', trim($header), $m)) {
            return null;
        }

        $startStr = $m[1];
        $endStr = $m[2];

        if ($startStr === '' && $endStr === '') {
            return null;
        }

        if ($startStr === '') {
            // Suffix range: last N bytes
            $suffix = (int) $endStr;
            if ($suffix <= 0) {
                return null;
            }
            $start = max(0, $totalLength - $suffix);
            $end = $totalLength - 1;
        } else {
            $start = (int) $startStr;
            $end = $endStr === '' ? ($totalLength - 1) : min((int) $endStr, $totalLength - 1);
        }

        if ($start > $end || $start >= $totalLength) {
            return null;
        }

        return [$start, $end];
    }

    /**
     * Crypto-Shredding & Space Reclamation for one or more nodes:
     *   1. Wipes wrapped_dek & deletes shares (cryptographic destruction)
     *   2. Marks chunks DEAD and adjusts slabs.live_bytes / slabs.dead_bytes
     *   3. Immediately retires & returns Tier 2 slab paths for O(1) disk unlink() after COMMIT
     *
     * @param list<string> $nodeIdsRaw16
     * @return list<string> Relative paths of Tier 2 slab files to unlink after DB commit
     */
    public static function cryptoShredNodesInTransaction(PDO $pdo, array $nodeIdsRaw16, string $targetNodeState = 'DELETED'): array
    {
        if ($nodeIdsRaw16 === []) {
            return [];
        }

        $tier2FilesToUnlink = [];

        foreach ($nodeIdsRaw16 as $nodeIdRaw) {
            // 1. Destroy share keys & share records
            $delShares = $pdo->prepare('DELETE FROM shares WHERE node_id = :nid');
            $delShares->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $delShares->execute();

            // 2. Crypto-shred wrapped_dek and wipe encrypted metadata
            $shredNode = $pdo->prepare(
                'UPDATE nodes ' .
                'SET wrapped_dek = NULL, enc_meta = \'\', state = :state, file_fingerprint = NULL ' .
                'WHERE id = :nid'
            );
            $shredNode->bindValue(':state', $targetNodeState, PDO::PARAM_STR);
            $shredNode->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $shredNode->execute();

            // 3. Account chunk bytes per slab before transitioning chunks to DEAD
            $chunkTotals = $pdo->prepare(
                'SELECT c.slab_id, s.tier, s.file_path, ' .
                'SUM(CASE WHEN c.state = \'COMMITTED\' THEN c.byte_length ELSE 0 END) AS committed_bytes, ' .
                'SUM(CASE WHEN c.state = \'PENDING\' THEN c.byte_length ELSE 0 END) AS pending_bytes ' .
                'FROM chunks c ' .
                'INNER JOIN slabs s ON s.id = c.slab_id ' .
                'WHERE c.node_id = :nid AND c.state IN (\'COMMITTED\', \'PENDING\') ' .
                'GROUP BY c.slab_id, s.tier, s.file_path'
            );
            $chunkTotals->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $chunkTotals->execute();
            $rows = $chunkTotals->fetchAll();

            $deadChunks = $pdo->prepare(
                'UPDATE chunks SET state = \'DEAD\' ' .
                'WHERE node_id = :nid AND state IN (\'COMMITTED\', \'PENDING\')'
            );
            $deadChunks->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $deadChunks->execute();

            foreach ($rows as $row) {
                $slabId = (int) $row['slab_id'];
                $tier = (int) $row['tier'];
                $committedBytes = (int) $row['committed_bytes'];
                $pendingBytes = (int) $row['pending_bytes'];

                if ($tier === 2) {
                    // Dedicated Tier 2 container: immediately retire for O(1) unlink()
                    $retire = $pdo->prepare(
                        'UPDATE slabs SET live_bytes = 0, dead_bytes = dead_bytes + :add_dead, state = \'RETIRED\' ' .
                        'WHERE id = :sid'
                    );
                    $retire->execute([
                        ':add_dead' => $committedBytes + $pendingBytes,
                        ':sid' => $slabId,
                    ]);
                    $tier2FilesToUnlink[] = (string) $row['file_path'];
                } else {
                    // Tier 1 shared slab: subtract committed from live_bytes, add all to dead_bytes
                    $updSlab = $pdo->prepare(
                        'UPDATE slabs ' .
                        'SET live_bytes = CASE WHEN live_bytes >= :comm THEN live_bytes - :comm2 ELSE 0 END, ' .
                        '    dead_bytes = dead_bytes + :total_dead ' .
                        'WHERE id = :sid'
                    );
                    $updSlab->execute([
                        ':comm' => $committedBytes,
                        ':comm2' => $committedBytes,
                        ':total_dead' => $committedBytes + $pendingBytes,
                        ':sid' => $slabId,
                    ]);
                }
            }

            // Also retire any empty Tier 2 slab created for this node even if 0 chunks were written
            $t2Path = 't2/node_' . bin2hex($nodeIdRaw) . '.vpack';
            $t2Sel = $pdo->prepare('SELECT id, file_path FROM slabs WHERE tier = 2 AND file_path = :p AND state != \'RETIRED\'');
            $t2Sel->execute([':p' => $t2Path]);
            $t2Row = $t2Sel->fetch();
            if ($t2Row !== false) {
                $pdo->prepare('UPDATE slabs SET live_bytes = 0, state = \'RETIRED\' WHERE id = :id')
                    ->execute([':id' => (int) $t2Row['id']]);
                $tier2FilesToUnlink[] = (string) $t2Row['file_path'];
            }
        }

        return array_values(array_unique($tier2FilesToUnlink));
    }

    /**
     * Unlink retired physical slab files from disk safely (call AFTER DB transaction commits).
     *
     * @param list<string> $relativePaths
     */
    public static function unlinkSlabFiles(array $relativePaths): int
    {
        $unlinked = 0;
        foreach ($relativePaths as $relPath) {
            try {
                $absPath = self::resolveSlabPath($relPath);
                if (is_file($absPath) && @unlink($absPath)) {
                    $unlinked++;
                }
            } catch (Throwable $e) {
                Http::log('app', 'warning', 'Failed to unlink retired slab file', [
                    'path' => $relPath,
                    'error' => $e->getMessage(),
                ]);
            }
        }
        return $unlinked;
    }
}
