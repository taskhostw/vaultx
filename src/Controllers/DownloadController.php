<?php

declare(strict_types=1);

namespace VaultX\Controllers;

use PDO;
use VaultX\Database\Connection;
use VaultX\Http\ApiException;
use VaultX\Http\Http;
use VaultX\Security\Auth;
use VaultX\Storage\FrameCodec;
use VaultX\Storage\SlabManager;
use VaultX\Support\Uuid;

final class DownloadController
{
    /**
     * GET /api/download/{nodeId}/manifest
     * Returns encrypted metadata, wrapped_dek, and ordered chunk descriptors for streaming client decryption.
     */
    public function manifest(string $nodeIdStr): never
    {
        $auth = Auth::requireAuth();
        $nodeIdRaw = Uuid::fromString($nodeIdStr, 'node_id');

        $pdo = Connection::get();
        $node = $this->fetchAccessibleFile($pdo, $auth['id'], $nodeIdRaw);

        $cStmt = $pdo->prepare(
            'SELECT chunk_index, plain_length, byte_length, iv, frame_crc32 ' .
            'FROM chunks WHERE node_id = :nid AND state = \'COMMITTED\' ORDER BY chunk_index ASC'
        );
        $cStmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
        $cStmt->execute();

        $chunks = [];
        foreach ($cStmt->fetchAll() as $row) {
            $plainLen = (int) $row['plain_length'];
            $storedLen = FrameCodec::storedPayloadLengthFromFrame((int) $row['byte_length']);
            $chunks[] = [
                'index' => (int) $row['chunk_index'],
                'plain_length' => $plainLen,
                'stored_length' => $storedLen,
                'cipher_length' => FrameCodec::cipherWithTagLength($storedLen),
                'compressed' => $storedLen < $plainLen,
                'iv' => base64_encode((string) $row['iv']),
                'crc32c' => sprintf('%08x', (int) $row['frame_crc32']),
            ];
        }

        Http::json([
            'node_id' => Uuid::toString((string) $node['id']),
            'total_size' => (int) $node['total_size'],
            'total_chunks' => (int) $node['total_chunks'],
            'enc_meta' => base64_encode((string) $node['enc_meta']),
            'meta_iv' => base64_encode((string) $node['meta_iv']),
            'wrapped_dek' => $node['wrapped_dek'] !== null ? base64_encode((string) $node['wrapped_dek']) : null,
            'expires_at' => $node['expires_at'],
            'chunks' => $chunks,
        ]);
    }

    /**
     * GET /api/download/{nodeId}/chunk/{chunkIndex}
     * O(1) fseek() directly to chunk offset in .vpack slab and streams encrypted payload || GCM tag
     * in 64 KB buffers with optional RFC 9110 HTTP Range support (< 16 MB PHP RAM).
     */
    public function chunk(string $nodeIdStr, string $chunkIndexStr): never
    {
        $auth = Auth::requireAuth();
        $nodeIdRaw = Uuid::fromString($nodeIdStr, 'node_id');

        $chunkIndex = filter_var($chunkIndexStr, FILTER_VALIDATE_INT);
        if ($chunkIndex === false || $chunkIndex < 0) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'chunk_index must be a non-negative integer.');
        }

        $pdo = Connection::get();
        $this->fetchAccessibleFile($pdo, $auth['id'], $nodeIdRaw);

        $stmt = $pdo->prepare(
            'SELECT c.id, c.chunk_index, c.byte_offset, c.byte_length, c.plain_length, c.iv, c.frame_crc32, s.file_path ' .
            'FROM chunks c ' .
            'INNER JOIN slabs s ON s.id = c.slab_id ' .
            'WHERE c.node_id = :nid AND c.chunk_index = :idx AND c.state = \'COMMITTED\' ' .
            'LIMIT 1'
        );
        $stmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
        $stmt->bindValue(':idx', $chunkIndex, PDO::PARAM_INT);
        $stmt->execute();
        $chunkRow = $stmt->fetch();

        if ($chunkRow === false) {
            throw new ApiException(404, 'CHUNK_NOT_FOUND', "Committed chunk {$chunkIndex} not found.");
        }

        // Release PHP session file lock before streaming so parallel chunk fetches never block each other!
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }

        $rangeHeader = isset($_SERVER['HTTP_RANGE']) && is_string($_SERVER['HTTP_RANGE'])
            ? $_SERVER['HTTP_RANGE']
            : null;

        SlabManager::streamChunkHttp($chunkRow, $rangeHeader);
    }

    /**
     * @return array<string, mixed>
     */
    private function fetchAccessibleFile(PDO $pdo, int $userId, string $nodeIdRaw): array
    {
        $stmt = $pdo->prepare(
            'SELECT id, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, state, expires_at ' .
            'FROM nodes ' .
            'WHERE id = :nid AND user_id = :uid AND node_type = \'FILE\' AND state IN (\'ACTIVE\', \'TRASH\') ' .
            'LIMIT 1'
        );
        $stmt->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
        $stmt->bindValue(':uid', $userId, PDO::PARAM_INT);
        $stmt->execute();
        $node = $stmt->fetch();

        if ($node === false) {
            throw new ApiException(404, 'NODE_NOT_FOUND', 'File not found.');
        }

        if ($node['expires_at'] !== null && strtotime((string) $node['expires_at'] . ' UTC') <= time()) {
            throw new ApiException(410, 'NODE_EXPIRED', 'This file has expired and is no longer accessible.');
        }

        if ($node['wrapped_dek'] === null) {
            throw new ApiException(410, 'NODE_SHREDDED', 'File encryption key has been cryptographically destroyed.');
        }

        return $node;
    }
}
