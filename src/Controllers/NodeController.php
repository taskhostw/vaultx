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
use VaultX\Storage\SlabManager;
use VaultX\Support\Uuid;

final class NodeController
{
    private const int MAX_ENC_META_BYTES = 2 * 1024 * 1024;
    private const int MAX_BREADCRUMB_DEPTH = 64;

    /**
     * GET /api/nodes?view=drive|trash|expiring|all&parent_id=<uuid|null>
     * Lists encrypted nodes (0-inode virtual folders + files) and breadcrumb chain.
     */
    public function index(): never
    {
        $auth = Auth::requireAuth();
        $pdo = Connection::get();

        $view = strtolower(trim((string) ($_GET['view'] ?? 'drive')));
        $parentParam = isset($_GET['parent_id']) && is_string($_GET['parent_id']) ? trim($_GET['parent_id']) : '';
        $parentIdRaw = ($parentParam !== '' && strtolower($parentParam) !== 'root')
            ? Uuid::fromString($parentParam, 'parent_id')
            : null;

        $breadcrumbs = [];

        if ($view === 'trash') {
            $stmt = $pdo->prepare(
                'SELECT id, parent_id, node_type, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, state, expires_at, created_at, updated_at ' .
                'FROM nodes ' .
                'WHERE user_id = :uid AND state = \'TRASH\' ' .
                'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) ' .
                'ORDER BY node_type ASC, updated_at DESC'
            );
            $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $stmt->execute();
            $rows = $stmt->fetchAll();
        } elseif ($view === 'expiring') {
            $stmt = $pdo->prepare(
                'SELECT id, parent_id, node_type, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, state, expires_at, created_at, updated_at ' .
                'FROM nodes ' .
                'WHERE user_id = :uid AND state = \'ACTIVE\' AND expires_at IS NOT NULL AND expires_at > UTC_TIMESTAMP() ' .
                'ORDER BY expires_at ASC'
            );
            $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $stmt->execute();
            $rows = $stmt->fetchAll();
        } elseif ($view === 'all') {
            // Bounded paginated encrypted index so PHP RAM always stays well under 16 MB
            $limit = max(1, min(500, (int) ($_GET['limit'] ?? 250)));
            $offset = max(0, (int) ($_GET['offset'] ?? 0));
            $stmt = $pdo->prepare(
                'SELECT id, parent_id, node_type, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, state, expires_at, created_at, updated_at ' .
                'FROM nodes ' .
                'WHERE user_id = :uid AND state = \'ACTIVE\' ' .
                'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) ' .
                'ORDER BY node_type ASC, created_at DESC ' .
                'LIMIT :lim OFFSET :off'
            );
            $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $stmt->bindValue(':lim', $limit, PDO::PARAM_INT);
            $stmt->bindValue(':off', $offset, PDO::PARAM_INT);
            $stmt->execute();
            $rows = $stmt->fetchAll();
        } else {
            // Standard folder view ('drive')
            if ($parentIdRaw !== null) {
                $breadcrumbs = $this->buildBreadcrumbs($pdo, $auth['id'], $parentIdRaw);
                if ($breadcrumbs === []) {
                    throw new ApiException(404, 'FOLDER_NOT_FOUND', 'Requested folder does not exist or is not active.');
                }

                $stmt = $pdo->prepare(
                    'SELECT id, parent_id, node_type, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, state, expires_at, created_at, updated_at ' .
                    'FROM nodes ' .
                    'WHERE user_id = :uid AND parent_id = :pid AND state = \'ACTIVE\' ' .
                    'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) ' .
                    'ORDER BY node_type ASC, created_at DESC'
                );
                $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                $stmt->bindValue(':pid', $parentIdRaw, PDO::PARAM_LOB);
                $stmt->execute();
            } else {
                $stmt = $pdo->prepare(
                    'SELECT id, parent_id, node_type, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, state, expires_at, created_at, updated_at ' .
                    'FROM nodes ' .
                    'WHERE user_id = :uid AND parent_id IS NULL AND state = \'ACTIVE\' ' .
                    'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) ' .
                    'ORDER BY node_type ASC, created_at DESC'
                );
                $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                $stmt->execute();
            }
            $rows = $stmt->fetchAll();
        }

        // Attach active share count per node so UI can show shared badges cleanly
        $shareCounts = $this->fetchActiveShareCounts($pdo, $auth['id']);

        $formatted = [];
        foreach ($rows as $row) {
            $item = self::formatNode($row);
            $item['share_count'] = $shareCounts[$item['id']] ?? 0;
            $formatted[] = $item;
        }

        Http::json([
            'view' => $view,
            'parent_id' => $parentIdRaw !== null ? Uuid::toString($parentIdRaw) : null,
            'breadcrumbs' => $breadcrumbs,
            'nodes' => $formatted,
        ]);
    }

    /**
     * POST /api/nodes/folder
     * Creates a 0-inode virtual encrypted folder.
     */
    public function createFolder(): never
    {
        $auth = Auth::requireAuth();
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $parentIdRaw = null;
        if (isset($body['parent_id']) && $body['parent_id'] !== null && $body['parent_id'] !== '') {
            $parentIdRaw = Uuid::fromString($body['parent_id'], 'parent_id');
        }

        $encMeta = Http::decodeBase64Strict($body['enc_meta'] ?? null, 'enc_meta', 16, self::MAX_ENC_META_BYTES);
        $metaIv = Http::decodeBase64Strict($body['meta_iv'] ?? null, 'meta_iv', 12, 12);
        $wrappedDek = Http::decodeBase64Strict($body['wrapped_dek'] ?? null, 'wrapped_dek', 16, 128);
        $expiresAtSql = UploadController::parseOptionalFutureUtc($body['expires_at'] ?? null);

        $created = Connection::transaction(static function (PDO $pdo) use (
            $auth,
            $parentIdRaw,
            $encMeta,
            $metaIv,
            $wrappedDek,
            $expiresAtSql
        ): array {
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
                    throw new ApiException(404, 'PARENT_NOT_FOUND', 'Target parent folder not found.');
                }
            }

            $nodeIdRaw = Uuid::v7Bytes();
            $ins = $pdo->prepare(
                'INSERT INTO nodes ' .
                '(id, user_id, parent_id, node_type, file_fingerprint, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, state, expires_at) ' .
                'VALUES (:id, :uid, :pid, \'FOLDER\', NULL, 0, 0, :enc_meta, :meta_iv, :wdek, \'ACTIVE\', :exp)'
            );
            $ins->bindValue(':id', $nodeIdRaw, PDO::PARAM_LOB);
            $ins->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            if ($parentIdRaw === null) {
                $ins->bindValue(':pid', null, PDO::PARAM_NULL);
            } else {
                $ins->bindValue(':pid', $parentIdRaw, PDO::PARAM_LOB);
            }
            $ins->bindValue(':enc_meta', $encMeta, PDO::PARAM_LOB);
            $ins->bindValue(':meta_iv', $metaIv, PDO::PARAM_LOB);
            $ins->bindValue(':wdek', $wrappedDek, PDO::PARAM_LOB);
            if ($expiresAtSql === null) {
                $ins->bindValue(':exp', null, PDO::PARAM_NULL);
            } else {
                $ins->bindValue(':exp', $expiresAtSql, PDO::PARAM_STR);
            }
            $ins->execute();

            $sel = $pdo->prepare(
                'SELECT id, parent_id, node_type, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, state, expires_at, created_at, updated_at ' .
                'FROM nodes WHERE id = :id LIMIT 1'
            );
            $sel->bindValue(':id', $nodeIdRaw, PDO::PARAM_LOB);
            $sel->execute();
            return (array) $sel->fetch();
        });

        Http::json([
            'ok' => true,
            'node' => self::formatNode($created),
        ], 201);
    }

    /**
     * PATCH /api/nodes/{nodeId}
     * Updates encrypted metadata (rename/tags/notes), moves to another virtual folder (with cycle check),
     * and/or sets/clears TTL (expires_at).
     */
    public function update(string $nodeIdStr): never
    {
        $auth = Auth::requireAuth();
        $body = Http::jsonBody();
        Csrf::verifyOrFail($body);

        $nodeIdRaw = Uuid::fromString($nodeIdStr, 'node_id');

        $hasMeta = array_key_exists('enc_meta', $body);
        $hasParent = array_key_exists('parent_id', $body);
        $hasExpires = array_key_exists('expires_at', $body);

        if (!$hasMeta && !$hasParent && !$hasExpires) {
            throw new ApiException(422, 'VALIDATION_ERROR', 'Provide at least one field to update (enc_meta, parent_id, or expires_at).');
        }

        $encMeta = null;
        $metaIv = null;
        if ($hasMeta) {
            $encMeta = Http::decodeBase64Strict($body['enc_meta'], 'enc_meta', 16, self::MAX_ENC_META_BYTES);
            $metaIv = Http::decodeBase64Strict($body['meta_iv'] ?? null, 'meta_iv', 12, 12);
        }

        $newParentRaw = null;
        if ($hasParent && $body['parent_id'] !== null && $body['parent_id'] !== '') {
            $newParentRaw = Uuid::fromString($body['parent_id'], 'parent_id');
        }

        $newExpiresSql = null;
        if ($hasExpires) {
            $newExpiresSql = UploadController::parseOptionalFutureUtc($body['expires_at']);
        }

        $updated = Connection::transaction(function (PDO $pdo) use (
            $auth,
            $nodeIdRaw,
            $hasMeta,
            $encMeta,
            $metaIv,
            $hasParent,
            $newParentRaw,
            $hasExpires,
            $newExpiresSql
        ): array {
            // Serialize concurrent folder moves per user so two opposite moves (A->B & B->A) can NEVER form a cycle
            if ($hasParent) {
                $uLock = $pdo->prepare('SELECT id FROM users WHERE id = :uid LIMIT 1 FOR UPDATE');
                $uLock->execute([':uid' => $auth['id']]);
            }

            $sel = $pdo->prepare(
                'SELECT id, parent_id, node_type, state, expires_at ' .
                'FROM nodes WHERE id = :nid AND user_id = :uid AND state = \'ACTIVE\' LIMIT 1 FOR UPDATE'
            );
            $sel->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $sel->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $sel->execute();
            $node = $sel->fetch();

            if ($node === false) {
                throw new ApiException(404, 'NODE_NOT_FOUND', 'Active node not found.');
            }
            if ($node['expires_at'] !== null && strtotime((string) $node['expires_at'] . ' UTC') <= time()) {
                throw new ApiException(410, 'NODE_EXPIRED', 'Node has expired.');
            }

            if ($hasParent && $newParentRaw !== null) {
                if (hash_equals($nodeIdRaw, $newParentRaw)) {
                    throw new ApiException(422, 'INVALID_MOVE', 'A folder cannot be moved into itself.');
                }

                // Verify target parent is an ACTIVE folder owned by this user
                $pStmt = $pdo->prepare(
                    'SELECT id FROM nodes ' .
                    'WHERE id = :pid AND user_id = :uid AND node_type = \'FOLDER\' AND state = \'ACTIVE\' ' .
                    'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) LIMIT 1'
                );
                $pStmt->bindValue(':pid', $newParentRaw, PDO::PARAM_LOB);
                $pStmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                $pStmt->execute();
                if ($pStmt->fetch() === false) {
                    throw new ApiException(404, 'PARENT_NOT_FOUND', 'Destination folder does not exist.');
                }

                // Cycle check: if moving a folder, ensure destination is not inside its own subtree
                if ($node['node_type'] === 'FOLDER') {
                    $this->assertNotDescendant($pdo, $auth['id'], $nodeIdRaw, $newParentRaw);
                }
            }

            $sets = [];
            $params = [];

            if ($hasMeta && $encMeta !== null && $metaIv !== null) {
                $sets[] = 'enc_meta = :enc_meta';
                $sets[] = 'meta_iv = :meta_iv';
                $params[':enc_meta'] = [$encMeta, PDO::PARAM_LOB];
                $params[':meta_iv'] = [$metaIv, PDO::PARAM_LOB];
            }

            if ($hasParent) {
                $sets[] = 'parent_id = :parent_id';
                $params[':parent_id'] = $newParentRaw === null
                    ? [null, PDO::PARAM_NULL]
                    : [$newParentRaw, PDO::PARAM_LOB];
            }

            if ($hasExpires) {
                $sets[] = 'expires_at = :expires_at';
                $params[':expires_at'] = $newExpiresSql === null
                    ? [null, PDO::PARAM_NULL]
                    : [$newExpiresSql, PDO::PARAM_STR];
            }

            $sql = 'UPDATE nodes SET ' . implode(', ', $sets) . ' WHERE id = :nid';
            $upd = $pdo->prepare($sql);
            foreach ($params as $key => [$val, $type]) {
                $upd->bindValue($key, $val, $type);
            }
            $upd->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $upd->execute();

            // Propagate folder TTL downward immediately so downloads & shares honor folder expiry without waiting for Governor
            if ($hasExpires && $newExpiresSql !== null && $node['node_type'] === 'FOLDER') {
                $descendants = $this->collectSubtreeIds($pdo, $auth['id'], $nodeIdRaw, ['ACTIVE', 'UPLOADING']);
                $propStmt = $pdo->prepare(
                    'UPDATE nodes SET expires_at = :exp ' .
                    'WHERE id = :cid AND user_id = :uid AND (expires_at IS NULL OR expires_at > :exp2)'
                );
                foreach ($descendants as $cidRaw) {
                    if (hash_equals($nodeIdRaw, $cidRaw)) {
                        continue;
                    }
                    $propStmt->bindValue(':exp', $newExpiresSql, PDO::PARAM_STR);
                    $propStmt->bindValue(':cid', $cidRaw, PDO::PARAM_LOB);
                    $propStmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                    $propStmt->bindValue(':exp2', $newExpiresSql, PDO::PARAM_STR);
                    $propStmt->execute();
                }
            }

            $after = $pdo->prepare(
                'SELECT id, parent_id, node_type, total_size, total_chunks, enc_meta, meta_iv, wrapped_dek, state, expires_at, created_at, updated_at ' .
                'FROM nodes WHERE id = :nid LIMIT 1'
            );
            $after->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $after->execute();
            return (array) $after->fetch();
        });

        Http::json([
            'ok' => true,
            'node' => self::formatNode($updated),
        ]);
    }

    /**
     * POST /api/nodes/{nodeId}/trash
     * Soft-deletes a file or folder subtree into TRASH.
     */
    public function trash(string $nodeIdStr): never
    {
        $auth = Auth::requireAuth();
        Csrf::verifyOrFail();
        $nodeIdRaw = Uuid::fromString($nodeIdStr, 'node_id');

        $count = Connection::transaction(function (PDO $pdo) use ($auth, $nodeIdRaw): int {
            $sel = $pdo->prepare(
                'SELECT id, node_type, state FROM nodes WHERE id = :nid AND user_id = :uid LIMIT 1 FOR UPDATE'
            );
            $sel->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $sel->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $sel->execute();
            $node = $sel->fetch();

            if ($node === false || $node['state'] !== 'ACTIVE') {
                throw new ApiException(404, 'NODE_NOT_FOUND', 'Active node not found.');
            }

            $ids = $node['node_type'] === 'FOLDER'
                ? $this->collectSubtreeIds($pdo, $auth['id'], $nodeIdRaw, ['ACTIVE', 'UPLOADING'])
                : [$nodeIdRaw];

            $upd = $pdo->prepare(
                'UPDATE nodes SET state = \'TRASH\' WHERE id = :id AND user_id = :uid AND state IN (\'ACTIVE\', \'UPLOADING\')'
            );
            $affected = 0;
            foreach ($ids as $idRaw) {
                $upd->bindValue(':id', $idRaw, PDO::PARAM_LOB);
                $upd->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                $upd->execute();
                $affected += $upd->rowCount();
            }

            return $affected;
        });

        Http::json(['ok' => true, 'trashed_count' => $count]);
    }

    /**
     * POST /api/nodes/{nodeId}/restore
     * Restores a trashed node (and its trashed descendants) back to ACTIVE.
     * If its original parent folder is no longer ACTIVE, restores cleanly to root (parent_id = NULL).
     */
    public function restore(string $nodeIdStr): never
    {
        $auth = Auth::requireAuth();
        Csrf::verifyOrFail();
        $nodeIdRaw = Uuid::fromString($nodeIdStr, 'node_id');

        $result = Connection::transaction(function (PDO $pdo) use ($auth, $nodeIdRaw): array {
            $sel = $pdo->prepare(
                'SELECT id, parent_id, node_type, state, expires_at FROM nodes WHERE id = :nid AND user_id = :uid LIMIT 1 FOR UPDATE'
            );
            $sel->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $sel->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $sel->execute();
            $node = $sel->fetch();

            if ($node === false || $node['state'] !== 'TRASH') {
                throw new ApiException(404, 'NODE_NOT_FOUND', 'Trashed node not found.');
            }
            if ($node['expires_at'] !== null && strtotime((string) $node['expires_at'] . ' UTC') <= time()) {
                throw new ApiException(410, 'NODE_EXPIRED', 'Cannot restore an expired node.');
            }

            $reparentToRoot = false;
            if ($node['parent_id'] !== null) {
                $pStmt = $pdo->prepare(
                    'SELECT id FROM nodes ' .
                    'WHERE id = :pid AND user_id = :uid AND node_type = \'FOLDER\' AND state = \'ACTIVE\' ' .
                    'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) LIMIT 1'
                );
                $pStmt->bindValue(':pid', (string) $node['parent_id'], PDO::PARAM_LOB);
                $pStmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                $pStmt->execute();
                if ($pStmt->fetch() === false) {
                    $reparentToRoot = true;
                }
            }

            $ids = $node['node_type'] === 'FOLDER'
                ? $this->collectSubtreeIds($pdo, $auth['id'], $nodeIdRaw, ['TRASH'])
                : [$nodeIdRaw];

            $upd = $pdo->prepare('UPDATE nodes SET state = \'ACTIVE\' WHERE id = :id AND user_id = :uid AND state = \'TRASH\'');
            $restored = 0;
            foreach ($ids as $idRaw) {
                $upd->bindValue(':id', $idRaw, PDO::PARAM_LOB);
                $upd->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
                $upd->execute();
                $restored += $upd->rowCount();
            }

            if ($reparentToRoot) {
                $rp = $pdo->prepare('UPDATE nodes SET parent_id = NULL WHERE id = :id');
                $rp->bindValue(':id', $nodeIdRaw, PDO::PARAM_LOB);
                $rp->execute();
            }

            return ['restored_count' => $restored, 'moved_to_root' => $reparentToRoot];
        });

        Http::json([
            'ok' => true,
            'restored_count' => $result['restored_count'],
            'moved_to_root' => $result['moved_to_root'],
        ]);
    }

    /**
     * DELETE /api/nodes/{nodeId}
     * Permanently destroys a file or folder subtree via Crypto-Shredding (wipes wrapped_dek + shares,
     * marks chunks DEAD, immediately unlinks Tier 2 containers).
     */
    public function destroy(string $nodeIdStr): never
    {
        $auth = Auth::requireAuth();
        Csrf::verifyOrFail();
        $nodeIdRaw = Uuid::fromString($nodeIdStr, 'node_id');

        $outcome = Connection::transaction(function (PDO $pdo) use ($auth, $nodeIdRaw): array {
            $sel = $pdo->prepare(
                'SELECT id, node_type, state FROM nodes WHERE id = :nid AND user_id = :uid LIMIT 1 FOR UPDATE'
            );
            $sel->bindValue(':nid', $nodeIdRaw, PDO::PARAM_LOB);
            $sel->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $sel->execute();
            $node = $sel->fetch();

            if ($node === false || !in_array($node['state'], ['ACTIVE', 'TRASH', 'UPLOADING'], true)) {
                throw new ApiException(404, 'NODE_NOT_FOUND', 'Node not found.');
            }

            $ids = $node['node_type'] === 'FOLDER'
                ? $this->collectSubtreeIds($pdo, $auth['id'], $nodeIdRaw, ['ACTIVE', 'TRASH', 'UPLOADING'])
                : [$nodeIdRaw];

            $tier2Files = SlabManager::cryptoShredNodesInTransaction($pdo, $ids, 'DELETED');
            return ['shredded_count' => count($ids), 'tier2_files' => $tier2Files];
        });

        $unlinked = SlabManager::unlinkSlabFiles($outcome['tier2_files']);

        Http::json([
            'ok' => true,
            'shredded_count' => $outcome['shredded_count'],
            'tier2_unlinked' => $unlinked,
        ]);
    }

    /**
     * POST /api/nodes/trash/empty
     * Permanently crypto-shreds all TRASH nodes owned by the authenticated user.
     */
    public function emptyTrash(): never
    {
        $auth = Auth::requireAuth();
        Csrf::verifyOrFail();

        $outcome = Connection::transaction(static function (PDO $pdo) use ($auth): array {
            $stmt = $pdo->prepare(
                'SELECT id FROM nodes WHERE user_id = :uid AND state = \'TRASH\' FOR UPDATE'
            );
            $stmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
            $stmt->execute();
            $ids = array_map(static fn (array $r): string => (string) $r['id'], $stmt->fetchAll());

            if ($ids === []) {
                return ['shredded_count' => 0, 'tier2_files' => []];
            }

            $tier2Files = SlabManager::cryptoShredNodesInTransaction($pdo, $ids, 'DELETED');
            return ['shredded_count' => count($ids), 'tier2_files' => $tier2Files];
        });

        $unlinked = SlabManager::unlinkSlabFiles($outcome['tier2_files']);

        Http::json([
            'ok' => true,
            'shredded_count' => $outcome['shredded_count'],
            'tier2_unlinked' => $unlinked,
        ]);
    }

    /**
     * GET /api/stats
     * Live storage, slab health, and inode efficiency metrics for sidebar & admin telemetry.
     */
    public function stats(): never
    {
        $auth = Auth::requireAuth();
        $pdo = Connection::get();

        $nodeStatsStmt = $pdo->prepare(
            'SELECT ' .
            '  SUM(CASE WHEN node_type = \'FILE\' AND state = \'ACTIVE\' THEN 1 ELSE 0 END) AS active_files, ' .
            '  SUM(CASE WHEN node_type = \'FOLDER\' AND state = \'ACTIVE\' THEN 1 ELSE 0 END) AS active_folders, ' .
            '  COALESCE(SUM(CASE WHEN node_type = \'FILE\' AND state = \'ACTIVE\' THEN total_size ELSE 0 END), 0) AS active_bytes, ' .
            '  SUM(CASE WHEN node_type = \'FILE\' AND state = \'TRASH\' THEN 1 ELSE 0 END) AS trash_files, ' .
            '  COALESCE(SUM(CASE WHEN node_type = \'FILE\' AND state = \'TRASH\' THEN total_size ELSE 0 END), 0) AS trash_bytes, ' .
            '  SUM(CASE WHEN state = \'ACTIVE\' AND expires_at IS NOT NULL AND expires_at > UTC_TIMESTAMP() THEN 1 ELSE 0 END) AS expiring_nodes ' .
            'FROM nodes WHERE user_id = :uid'
        );
        $nodeStatsStmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
        $nodeStatsStmt->execute();
        $ns = $nodeStatsStmt->fetch() ?: [];

        $slabRow = $pdo->query(
            'SELECT ' .
            '  COUNT(*) AS total_slabs, ' .
            '  SUM(CASE WHEN tier = 1 THEN 1 ELSE 0 END) AS tier1_slabs, ' .
            '  SUM(CASE WHEN tier = 2 THEN 1 ELSE 0 END) AS tier2_slabs, ' .
            '  COALESCE(SUM(live_bytes), 0) AS live_bytes, ' .
            '  COALESCE(SUM(dead_bytes), 0) AS dead_bytes, ' .
            '  MIN(last_scrubbed_at) AS oldest_scrub_at ' .
            'FROM slabs WHERE state != \'RETIRED\''
        )->fetch() ?: [];

        $activeFiles = (int) ($ns['active_files'] ?? 0);
        $activeFolders = (int) ($ns['active_folders'] ?? 0);
        $trashFiles = (int) ($ns['trash_files'] ?? 0);
        $classicInodes = $activeFiles + $activeFolders + $trashFiles;
        $actualSlabs = (int) ($slabRow['total_slabs'] ?? 0);

        $inodeSavingsPct = 0.0;
        if ($classicInodes > 0) {
            $inodeSavingsPct = round(max(0.0, (1.0 - ($actualSlabs / $classicInodes)) * 100.0), 2);
        }

        $liveBytes = (int) ($slabRow['live_bytes'] ?? 0);
        $deadBytes = (int) ($slabRow['dead_bytes'] ?? 0);
        $deadRatioPct = ($liveBytes + $deadBytes) > 0
            ? round(($deadBytes / ($liveBytes + $deadBytes)) * 100.0, 2)
            : 0.0;

        $isAdmin = ($auth['id'] === 1);

        $metrics = [];
        $slabsDetail = [];
        if ($isAdmin) {
            $metricsRows = $pdo->query(
                'SELECT metric_key, metric_value, updated_at FROM system_metrics ' .
                'WHERE metric_key NOT LIKE \'%secret%\' ' .
                'ORDER BY metric_key ASC'
            )->fetchAll();
            foreach ($metricsRows as $m) {
                $metrics[(string) $m['metric_key']] = [
                    'value' => (string) $m['metric_value'],
                    'updated_at' => (string) $m['updated_at'],
                ];
            }

            $slabDetailRows = $pdo->query(
                'SELECT id, tier, file_path, write_cursor, live_bytes, dead_bytes, state, last_scrubbed_at, created_at ' .
                'FROM slabs WHERE state != \'RETIRED\' ORDER BY id DESC LIMIT 50'
            )->fetchAll();
            foreach ($slabDetailRows as $sr) {
                $sLive = (int) $sr['live_bytes'];
                $sDead = (int) $sr['dead_bytes'];
                $sTot = $sLive + $sDead;
                $slabsDetail[] = [
                    'id' => (int) $sr['id'],
                    'tier' => (int) $sr['tier'],
                    'file_path' => (string) $sr['file_path'],
                    'write_cursor' => (int) $sr['write_cursor'],
                    'live_bytes' => $sLive,
                    'dead_bytes' => $sDead,
                    'dead_ratio_pct' => $sTot > 0 ? round(($sDead / $sTot) * 100.0, 1) : 0.0,
                    'state' => (string) $sr['state'],
                    'last_scrubbed_at' => $sr['last_scrubbed_at'],
                    'created_at' => (string) $sr['created_at'],
                ];
            }
        }

        // Compute user's exact client-side compression savings across all active committed chunks
        $compStmt = $pdo->prepare(
            'SELECT ' .
            '  COALESCE(SUM(c.plain_length), 0) AS logical_bytes, ' .
            '  COALESCE(SUM(CASE WHEN c.byte_length >= 57 THEN c.byte_length - 57 ELSE 0 END), 0) AS stored_bytes, ' .
            '  SUM(CASE WHEN c.byte_length >= 57 AND (c.byte_length - 57) < c.plain_length THEN 1 ELSE 0 END) AS compressed_chunks, ' .
            '  COUNT(*) AS total_chunks ' .
            'FROM chunks c ' .
            'INNER JOIN nodes n ON n.id = c.node_id ' .
            'WHERE n.user_id = :uid AND n.state = \'ACTIVE\' AND c.state = \'COMMITTED\''
        );
        $compStmt->bindValue(':uid', $auth['id'], PDO::PARAM_INT);
        $compStmt->execute();
        $compRow = $compStmt->fetch() ?: [];
        $compLogical = (int) ($compRow['logical_bytes'] ?? 0);
        $compStored = (int) ($compRow['stored_bytes'] ?? 0);
        $compSavedBytes = max(0, $compLogical - $compStored);
        $compSavingsPct = $compLogical > 0 ? round(($compSavedBytes / $compLogical) * 100.0, 2) : 0.0;

        Http::json([
            'is_admin' => $isAdmin,
            'user' => [
                'active_files' => $activeFiles,
                'active_folders' => $activeFolders,
                'active_bytes' => (int) ($ns['active_bytes'] ?? 0),
                'stored_bytes' => $compStored,
                'compression_saved_bytes' => $compSavedBytes,
                'compression_savings_pct' => $compSavingsPct,
                'compressed_chunks' => (int) ($compRow['compressed_chunks'] ?? 0),
                'total_chunks' => (int) ($compRow['total_chunks'] ?? 0),
                'trash_files' => $trashFiles,
                'trash_bytes' => (int) ($ns['trash_bytes'] ?? 0),
                'expiring_nodes' => (int) ($ns['expiring_nodes'] ?? 0),
            ],
            'storage' => $isAdmin ? [
                'total_slabs' => $actualSlabs,
                'tier1_slabs' => (int) ($slabRow['tier1_slabs'] ?? 0),
                'tier2_slabs' => (int) ($slabRow['tier2_slabs'] ?? 0),
                'live_bytes' => $liveBytes,
                'dead_bytes' => $deadBytes,
                'dead_ratio_pct' => $deadRatioPct,
                'classic_inodes_estimate' => $classicInodes,
                'inode_savings_pct' => $inodeSavingsPct,
                'oldest_scrub_at' => $slabRow['oldest_scrub_at'] ?? null,
            ] : [
                'total_slabs' => 0,
                'tier1_slabs' => 0,
                'tier2_slabs' => 0,
                'live_bytes' => (int) ($ns['active_bytes'] ?? 0),
                'dead_bytes' => 0,
                'dead_ratio_pct' => 0.0,
                'classic_inodes_estimate' => $classicInodes,
                'inode_savings_pct' => 0.0,
                'oldest_scrub_at' => null,
            ],
            'slabs_detail' => $slabsDetail,
            'metrics' => $metrics,
        ]);
    }

    /**
     * GET /api/nodes/keys
     * Returns all non-shredded node IDs and their wrapped_dek values for client-side KEK rotation.
     */
    public function keys(): never
    {
        $auth = Auth::requireAuth();
        $pdo = Connection::get();

        $stmt = $pdo->prepare(
            'SELECT id, wrapped_dek FROM nodes ' .
            'WHERE user_id = :uid AND state IN (\'ACTIVE\', \'TRASH\', \'UPLOADING\') AND wrapped_dek IS NOT NULL'
        );
        $stmt->execute([':uid' => $auth['id']]);

        $items = [];
        foreach ($stmt->fetchAll() as $row) {
            $items[] = [
                'id' => Uuid::toString((string) $row['id']),
                'wrapped_dek' => base64_encode((string) $row['wrapped_dek']),
            ];
        }

        Http::json(['nodes' => $items]);
    }

    /**
     * Format a DB node row into standard API JSON payload.
     *
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    public static function formatNode(array $row): array
    {
        return [
            'id' => Uuid::toString((string) $row['id']),
            'parent_id' => $row['parent_id'] !== null ? Uuid::toString((string) $row['parent_id']) : null,
            'node_type' => (string) $row['node_type'],
            'total_size' => (int) $row['total_size'],
            'total_chunks' => (int) $row['total_chunks'],
            'enc_meta' => base64_encode((string) $row['enc_meta']),
            'meta_iv' => base64_encode((string) $row['meta_iv']),
            'wrapped_dek' => $row['wrapped_dek'] !== null ? base64_encode((string) $row['wrapped_dek']) : null,
            'state' => (string) $row['state'],
            'expires_at' => $row['expires_at'],
            'created_at' => (string) $row['created_at'],
            'updated_at' => (string) $row['updated_at'],
        ];
    }

    /**
     * Walk parent_id chain upwards to build encrypted breadcrumbs for a folder.
     *
     * @return list<array<string, mixed>>
     */
    private function buildBreadcrumbs(PDO $pdo, int $userId, string $folderIdRaw): array
    {
        $chain = [];
        $visited = [];
        $cursor = $folderIdRaw;

        $stmt = $pdo->prepare(
            'SELECT id, parent_id, enc_meta, meta_iv, wrapped_dek ' .
            'FROM nodes ' .
            'WHERE id = :id AND user_id = :uid AND node_type = \'FOLDER\' AND state = \'ACTIVE\' ' .
            'AND (expires_at IS NULL OR expires_at > UTC_TIMESTAMP()) LIMIT 1'
        );

        for ($depth = 0; $depth < self::MAX_BREADCRUMB_DEPTH && $cursor !== null; $depth++) {
            $hex = bin2hex($cursor);
            if (isset($visited[$hex])) {
                break;
            }
            $visited[$hex] = true;

            $stmt->bindValue(':id', $cursor, PDO::PARAM_LOB);
            $stmt->bindValue(':uid', $userId, PDO::PARAM_INT);
            $stmt->execute();
            $row = $stmt->fetch();

            if ($row === false) {
                return $depth === 0 ? [] : array_reverse($chain);
            }

            $chain[] = [
                'id' => Uuid::toString((string) $row['id']),
                'parent_id' => $row['parent_id'] !== null ? Uuid::toString((string) $row['parent_id']) : null,
                'enc_meta' => base64_encode((string) $row['enc_meta']),
                'meta_iv' => base64_encode((string) $row['meta_iv']),
                'wrapped_dek' => $row['wrapped_dek'] !== null ? base64_encode((string) $row['wrapped_dek']) : null,
            ];

            $cursor = $row['parent_id'] !== null ? (string) $row['parent_id'] : null;
        }

        return array_reverse($chain);
    }

    /**
     * Prevent moving a folder into one of its own descendants (cycle protection).
     */
    private function assertNotDescendant(PDO $pdo, int $userId, string $folderIdRaw, string $candidateParentRaw): void
    {
        $stmt = $pdo->prepare('SELECT parent_id FROM nodes WHERE id = :id AND user_id = :uid LIMIT 1');
        $cursor = $candidateParentRaw;
        $visited = [];

        for ($i = 0; $i < self::MAX_BREADCRUMB_DEPTH && $cursor !== null; $i++) {
            if (hash_equals($folderIdRaw, $cursor)) {
                throw new ApiException(422, 'CYCLE_DETECTED', 'Cannot move a folder inside its own descendant.');
            }
            $hex = bin2hex($cursor);
            if (isset($visited[$hex])) {
                break;
            }
            $visited[$hex] = true;

            $stmt->bindValue(':id', $cursor, PDO::PARAM_LOB);
            $stmt->bindValue(':uid', $userId, PDO::PARAM_INT);
            $stmt->execute();
            $row = $stmt->fetch();
            $cursor = ($row !== false && $row['parent_id'] !== null) ? (string) $row['parent_id'] : null;
        }

        if ($cursor !== null) {
            throw new ApiException(422, 'DEPTH_LIMIT_EXCEEDED', 'Folder hierarchy exceeds maximum safe nesting depth.');
        }
    }

    /**
     * Breadth-first subtree collection (compatible with both MySQL 8.0 and MariaDB 10.6 without CTE quirks).
     *
     * @param list<string> $allowedStates
     * @return list<string> Raw 16-byte UUIDs including root folder itself
     */
    private function collectSubtreeIds(PDO $pdo, int $userId, string $rootIdRaw, array $allowedStates): array
    {
        $collected = [$rootIdRaw];
        $seen = [bin2hex($rootIdRaw) => true];
        $frontier = [$rootIdRaw];

        $placeholders = implode(',', array_fill(0, count($allowedStates), '?'));
        $sql = "SELECT id, node_type FROM nodes WHERE user_id = ? AND parent_id = ? AND state IN ({$placeholders})";
        $stmt = $pdo->prepare($sql);

        while ($frontier !== []) {
            $nextFrontier = [];
            foreach ($frontier as $parentRaw) {
                $idx = 1;
                $stmt->bindValue($idx++, $userId, PDO::PARAM_INT);
                $stmt->bindValue($idx++, $parentRaw, PDO::PARAM_LOB);
                foreach ($allowedStates as $st) {
                    $stmt->bindValue($idx++, $st, PDO::PARAM_STR);
                }
                $stmt->execute();

                foreach ($stmt->fetchAll() as $child) {
                    $cid = (string) $child['id'];
                    $hex = bin2hex($cid);
                    if (!isset($seen[$hex])) {
                        $seen[$hex] = true;
                        $collected[] = $cid;
                        if ($child['node_type'] === 'FOLDER') {
                            $nextFrontier[] = $cid;
                        }
                    }
                }
            }
            $frontier = $nextFrontier;
        }

        return $collected;
    }

    /**
     * @return array<string, int> Map of node UUID string => active share count
     */
    private function fetchActiveShareCounts(PDO $pdo, int $userId): array
    {
        $stmt = $pdo->prepare(
            'SELECT s.node_id, COUNT(*) AS cnt ' .
            'FROM shares s ' .
            'INNER JOIN nodes n ON n.id = s.node_id ' .
            'WHERE n.user_id = :uid ' .
            'AND (s.expires_at IS NULL OR s.expires_at > UTC_TIMESTAMP()) ' .
            'AND (s.max_reads IS NULL OR s.read_count < s.max_reads) ' .
            'GROUP BY s.node_id'
        );
        $stmt->bindValue(':uid', $userId, PDO::PARAM_INT);
        $stmt->execute();

        $counts = [];
        foreach ($stmt->fetchAll() as $row) {
            $counts[Uuid::toString((string) $row['node_id'])] = (int) $row['cnt'];
        }
        return $counts;
    }
}
