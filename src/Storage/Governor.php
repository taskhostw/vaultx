<?php

declare(strict_types=1);

namespace VaultX\Storage;

use PDO;
use RuntimeException;
use Throwable;
use VaultX\Config\Env;
use VaultX\Database\Connection;
use VaultX\Http\Http;
use VaultX\Support\Uuid;

/**
 * VaultX Dynamic Inactivity Maintenance & Optimization Engine (Governor).
 *
 * Protected by 4 Safety Gates (Section 6):
 *   1. Inactivity Gate: exits immediately if last_api_activity < 15 min or an upload is active.
 *   2. LoadAvg & Memory Gate: defers if 1-min loadavg > threshold or PHP memory > 32 MB.
 *   3. Micro-Batch Budget: max 20 seconds runtime OR 64 MB data moved/scrubbed per run.
 *   4. Strict Priority Order:
 *        A) TTL Expiration & Crypto-Shredding (immediate Tier 2 O(1) unlink)
 *        B) Orphan PENDING Chunk Reservation Cleanup (> 2 hours)
 *        C) Resumable Copy-on-Write Tier 1 Compaction (dead ratio >= 30%, 15-frame atomic batches)
 *        D) Incremental CRC32C Bit-Rot Scrubbing
 */
final class Governor
{
    private const int COMPACT_BATCH_SIZE = 15; // Spec: 10-20 frames per atomic SQL update

    private float $startTime = 0.0;
    private int $budgetSeconds;
    private int $budgetBytes;
    private int $maxMemoryBytes;
    private float $maxLoadAvg;
    private int $idleMinutes;
    private float $compactDeadRatio;
    private int $orphanPendingHours;
    private int $abandonedUploadDays;
    private int $bytesProcessed = 0;

    /** @var array<string, mixed> */
    private array $report = [];

    public function __construct()
    {
        $this->idleMinutes = max(1, Env::getInt('GOVERNOR_IDLE_MINUTES', 15));
        $this->maxLoadAvg = max(0.25, Env::getFloat('GOVERNOR_MAX_LOADAVG', 2.0));
        $this->maxMemoryBytes = max(16, Env::getInt('GOVERNOR_MAX_MEMORY_MB', 32)) * 1024 * 1024;
        $this->budgetSeconds = max(5, Env::getInt('GOVERNOR_BUDGET_SECONDS', 20));
        $this->budgetBytes = max(4, Env::getInt('GOVERNOR_BUDGET_BYTES_MB', 64)) * 1024 * 1024;
        $this->compactDeadRatio = max(0.10, min(0.90, Env::getFloat('GOVERNOR_COMPACT_DEAD_RATIO', 0.30)));
        $this->orphanPendingHours = max(1, Env::getInt('GOVERNOR_ORPHAN_PENDING_HOURS', 2));
        $this->abandonedUploadDays = max(1, Env::getInt('GOVERNOR_ABANDONED_UPLOAD_DAYS', 7));
    }

    /**
     * Execute one Governor tick.
     *
     * @param bool $force Bypass inactivity gate (for manual admin CLI execution only)
     * @param bool $dryRun Skip mutating work after checking gates
     * @return array<string, mixed>
     */
    public function run(bool $force = false, bool $dryRun = false): array
    {
        $this->startTime = microtime(true);
        $this->bytesProcessed = 0;
        $this->report = [
            'status' => 'completed',
            'skip_reason' => null,
            'loadavg_1m' => $this->readLoadAverage1m(),
            'shredded_shares' => 0,
            'shredded_nodes' => 0,
            'tier2_unlinked' => 0,
            'orphans_cleaned' => 0,
            'compacted_chunks' => 0,
            'compacted_bytes' => 0,
            'retired_slabs' => 0,
            'scrubbed_chunks' => 0,
            'scrubbed_bytes' => 0,
            'bitrot_errors' => 0,
            'duration_ms' => 0,
            'peak_memory_mb' => 0.0,
        ];

        $lockFile = Env::logsPath() . DIRECTORY_SEPARATOR . 'governor.lock';
        if (!is_dir(dirname($lockFile))) {
            @mkdir(dirname($lockFile), 0750, true);
        }

        $lockFp = fopen($lockFile, 'c+');
        if ($lockFp === false || !flock($lockFp, LOCK_EX | LOCK_NB)) {
            if (is_resource($lockFp)) {
                fclose($lockFp);
            }
            return $this->finish('skipped', 'lock_held');
        }

        try {
            $pdo = Connection::get();

            // --- GATE 2: Load Average & Memory Gate ---
            if ($this->report['loadavg_1m'] > $this->maxLoadAvg) {
                return $this->finish('skipped', sprintf('high_loadavg(%.2f>%.2f)', $this->report['loadavg_1m'], $this->maxLoadAvg));
            }
            if (memory_get_usage(true) > $this->maxMemoryBytes) {
                return $this->finish('skipped', 'high_memory_usage');
            }

            if ($dryRun) {
                $inactivityBlock = $force ? null : $this->checkInactivityGate($pdo);
                return $this->finish('dry_run_ok', $inactivityBlock);
            }

            // --- PRIORITY A (Security-Critical): Always enforce TTL Crypto-Shredding on schedule ---
            // (Cannot be starved by API traffic; lightweight key-wipe & O(1) Tier 2 unlink)
            if ($this->hasBudget()) {
                $this->runTaskTtlCryptoShredding($pdo);
            }

            // --- GATE 1: Inactivity Gate (guards heavy background I/O: orphan cleanup, compaction, scrubbing) ---
            if (!$force) {
                $inactivityBlock = $this->checkInactivityGate($pdo);
                if ($inactivityBlock !== null) {
                    return $this->finish('skipped', $inactivityBlock);
                }
            }

            // --- Heavy Maintenance Tasks (guarded by Gate 1 + Gate 2 + Gate 3 micro-budget) ---
            if ($this->hasBudget()) {
                $this->runTaskOrphanPendingCleanup($pdo);
            }
            if ($this->hasBudget()) {
                $this->runTaskCompaction($pdo);
            }
            if ($this->hasBudget()) {
                $this->runTaskBitRotScrubbing($pdo);
            }

            return $this->finish('completed', null);
        } catch (Throwable $e) {
            Http::log('governor', 'error', 'Governor tick failed', [
                'error' => $e->getMessage(),
                'file' => $e->getFile(),
                'line' => $e->getLine(),
            ]);
            return $this->finish('error', $e->getMessage());
        } finally {
            flock($lockFp, LOCK_UN);
            fclose($lockFp);
        }
    }

    /**
     * Gate 1: Verify API has been idle >= GOVERNOR_IDLE_MINUTES and no active upload is in progress.
     */
    public function checkInactivityGate(PDO $pdo): ?string
    {
        $lastActivity = Connection::getMetric('last_api_activity');
        if ($lastActivity !== null && $lastActivity !== '') {
            $lastTs = strtotime($lastActivity . ' UTC');
            if ($lastTs !== false && (time() - $lastTs) < ($this->idleMinutes * 60)) {
                return 'api_active_recently';
            }
        }

        $stmt = $pdo->prepare(
            'SELECT COUNT(*) FROM nodes ' .
            'WHERE state = \'UPLOADING\' AND updated_at > DATE_SUB(UTC_TIMESTAMP(), INTERVAL :mins MINUTE)'
        );
        $stmt->bindValue(':mins', $this->idleMinutes, PDO::PARAM_INT);
        $stmt->execute();
        if ((int) $stmt->fetchColumn() > 0) {
            return 'active_upload_in_progress';
        }

        return null;
    }

    /**
     * Gate 2 helper: Read 1-minute system load average safely across Linux & Windows.
     */
    public function readLoadAverage1m(): float
    {
        if (is_readable('/proc/loadavg')) {
            $raw = @file_get_contents('/proc/loadavg');
            if (is_string($raw) && $raw !== '') {
                $parts = preg_split('/\s+/', trim($raw));
                if (isset($parts[0]) && is_numeric($parts[0])) {
                    return (float) $parts[0];
                }
            }
        }

        if (function_exists('sys_getloadavg')) {
            $avg = @sys_getloadavg();
            if (is_array($avg) && isset($avg[0]) && is_numeric($avg[0])) {
                return (float) $avg[0];
            }
        }

        return 0.0;
    }

    /**
     * Gate 3: Micro-batch budget check (<= 20s wall clock, <= 64 MB I/O, <= 32 MB PHP RAM).
     */
    public function hasBudget(): bool
    {
        if ((microtime(true) - $this->startTime) >= $this->budgetSeconds) {
            return false;
        }
        if ($this->bytesProcessed >= $this->budgetBytes) {
            return false;
        }
        if (memory_get_usage(true) > $this->maxMemoryBytes) {
            return false;
        }
        return true;
    }

    /**
     * Priority A: TTL Expiration & Crypto-Shredding (shares + nodes + O(1) Tier 2 unlink).
     */
    private function runTaskTtlCryptoShredding(PDO $pdo): void
    {
        // A1. Crypto-shred expired or read-exhausted shares
        $expiredShareTokens = $pdo->query(
            'SELECT token FROM shares ' .
            'WHERE (expires_at IS NOT NULL AND expires_at <= UTC_TIMESTAMP()) ' .
            '   OR (max_reads IS NOT NULL AND read_count >= max_reads) ' .
            'LIMIT 200'
        )->fetchAll(PDO::FETCH_COLUMN);

        if ($expiredShareTokens !== []) {
            Connection::transaction(static function (PDO $tx) use ($expiredShareTokens): void {
                $shred = $tx->prepare('UPDATE shares SET wrapped_dek_share = :junk WHERE token = :tok');
                $del = $tx->prepare('DELETE FROM shares WHERE token = :tok');
                foreach ($expiredShareTokens as $tok) {
                    $shred->bindValue(':junk', random_bytes(60), PDO::PARAM_LOB);
                    $shred->bindValue(':tok', (string) $tok, PDO::PARAM_STR);
                    $shred->execute();
                    $del->execute([':tok' => (string) $tok]);
                }
            });
            $this->report['shredded_shares'] += count($expiredShareTokens);
        }

        // A2. Crypto-shred expired nodes (cascading recursively through expired folders!) in micro-batches
        while ($this->hasBudget()) {
            $expiredRows = $pdo->query(
                'SELECT id, user_id, node_type FROM nodes ' .
                'WHERE state IN (\'ACTIVE\', \'TRASH\', \'UPLOADING\') ' .
                '  AND expires_at IS NOT NULL AND expires_at <= UTC_TIMESTAMP() ' .
                'LIMIT 50'
            )->fetchAll();

            if ($expiredRows === []) {
                break;
            }

            $allIds = [];
            $seen = [];
            foreach ($expiredRows as $row) {
                $idRaw = (string) $row['id'];
                $expanded = $row['node_type'] === 'FOLDER'
                    ? $this->collectDescendantSubtree($pdo, (int) $row['user_id'], $idRaw)
                    : [$idRaw];
                foreach ($expanded as $cid) {
                    $hex = bin2hex($cid);
                    if (!isset($seen[$hex])) {
                        $seen[$hex] = true;
                        $allIds[] = $cid;
                    }
                }
            }

            $tier2Paths = Connection::transaction(static function (PDO $tx) use ($allIds): array {
                return SlabManager::cryptoShredNodesInTransaction($tx, $allIds, 'EXPIRED');
            });

            $unlinked = SlabManager::unlinkSlabFiles($tier2Paths);
            $this->report['shredded_nodes'] += count($allIds);
            $this->report['tier2_unlinked'] += $unlinked;
        }

        // A3. Reclaim abandoned UPLOADING nodes untouched beyond GOVERNOR_ABANDONED_UPLOAD_DAYS
        while ($this->hasBudget()) {
            $abStmt = $pdo->prepare(
                'SELECT id FROM nodes ' .
                'WHERE state = \'UPLOADING\' ' .
                '  AND updated_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL :days DAY) ' .
                'LIMIT 25'
            );
            $abStmt->bindValue(':days', $this->abandonedUploadDays, PDO::PARAM_INT);
            $abStmt->execute();
            $abandoned = $abStmt->fetchAll(PDO::FETCH_COLUMN);

            if ($abandoned === []) {
                break;
            }

            $ids = array_map(static fn (mixed $v): string => (string) $v, $abandoned);
            $tier2Paths = Connection::transaction(static function (PDO $tx) use ($ids): array {
                return SlabManager::cryptoShredNodesInTransaction($tx, $ids, 'DELETED');
            });

            $unlinked = SlabManager::unlinkSlabFiles($tier2Paths);
            $this->report['shredded_nodes'] += count($ids);
            $this->report['tier2_unlinked'] += $unlinked;
        }
    }

    /**
     * Collect a folder and all active/trashed/uploading descendants for recursive TTL crypto-shredding.
     *
     * @return list<string>
     */
    private function collectDescendantSubtree(PDO $pdo, int $userId, string $folderIdRaw): array
    {
        $collected = [$folderIdRaw];
        $seen = [bin2hex($folderIdRaw) => true];
        $frontier = [$folderIdRaw];

        $stmt = $pdo->prepare(
            'SELECT id, node_type FROM nodes ' .
            'WHERE user_id = :uid AND parent_id = :pid AND state IN (\'ACTIVE\', \'TRASH\', \'UPLOADING\')'
        );

        while ($frontier !== []) {
            $next = [];
            foreach ($frontier as $parentRaw) {
                $stmt->bindValue(':uid', $userId, PDO::PARAM_INT);
                $stmt->bindValue(':pid', $parentRaw, PDO::PARAM_LOB);
                $stmt->execute();

                foreach ($stmt->fetchAll() as $child) {
                    $cid = (string) $child['id'];
                    $hex = bin2hex($cid);
                    if (!isset($seen[$hex])) {
                        $seen[$hex] = true;
                        $collected[] = $cid;
                        if ($child['node_type'] === 'FOLDER') {
                            $next[] = $cid;
                        }
                    }
                }
            }
            $frontier = $next;
        }

        return $collected;
    }

    /**
     * Priority B: Clean up orphaned PENDING chunk reservations older than 2 hours.
     */
    private function runTaskOrphanPendingCleanup(PDO $pdo): void
    {
        $hours = $this->orphanPendingHours;

        while ($this->hasBudget()) {
            $cleaned = Connection::transactionWithRetry(static function (PDO $tx) use ($hours): int {
                $stmt = $tx->prepare(
                    'SELECT id, slab_id, byte_length FROM chunks ' .
                    'WHERE state = \'PENDING\' ' .
                    '  AND created_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL :hrs HOUR) ' .
                    'LIMIT 100 FOR UPDATE'
                );
                $stmt->bindValue(':hrs', $hours, PDO::PARAM_INT);
                $stmt->execute();
                $rows = $stmt->fetchAll();

                if ($rows === []) {
                    return 0;
                }

                $deadBySlab = [];
                $updChunk = $tx->prepare('UPDATE chunks SET state = \'DEAD\' WHERE id = :id AND state = \'PENDING\'');

                foreach ($rows as $row) {
                    $updChunk->bindValue(':id', (string) $row['id'], PDO::PARAM_LOB);
                    $updChunk->execute();
                    if ($updChunk->rowCount() === 1) {
                        $sid = (int) $row['slab_id'];
                        $deadBySlab[$sid] = ($deadBySlab[$sid] ?? 0) + (int) $row['byte_length'];
                    }
                }

                $updSlab = $tx->prepare('UPDATE slabs SET dead_bytes = dead_bytes + :len WHERE id = :sid');
                foreach ($deadBySlab as $sid => $bytes) {
                    $updSlab->execute([':len' => $bytes, ':sid' => $sid]);
                }

                return count($rows);
            });

            $this->report['orphans_cleaned'] += $cleaned;
            if ($cleaned < 100) {
                break;
            }
        }
    }

    /**
     * Priority C: Resumable Copy-on-Write Incremental Compaction for fragmented Tier 1 slabs (>= 30% dead).
     */
    private function runTaskCompaction(PDO $pdo): void
    {
        // C0. First unlink RETIRED Tier 1 slabs that have passed their 5-min download grace cooldown,
        //     and retire any SEALED/COMPACTING Tier 1 slabs with zero live/pending chunks.
        $this->unlinkCooledRetiredTier1Slabs($pdo);
        $this->retireEmptyTier1Slabs($pdo);

        while ($this->hasBudget()) {
            $sourceSlab = $this->selectCompactionCandidate($pdo);
            if ($sourceSlab === null) {
                return;
            }

            $srcSlabId = (int) $sourceSlab['id'];
            $srcAbsPath = SlabManager::resolveSlabPath((string) $sourceSlab['file_path']);

            // Fetch next micro-batch of 15 live (COMMITTED) chunks from source slab
            $cStmt = $pdo->prepare(
                'SELECT id, byte_offset, byte_length, frame_crc32 ' .
                'FROM chunks WHERE slab_id = :sid AND state = \'COMMITTED\' ' .
                'ORDER BY byte_offset ASC LIMIT ' . self::COMPACT_BATCH_SIZE
            );
            $cStmt->execute([':sid' => $srcSlabId]);
            $batch = $cStmt->fetchAll();

            if ($batch === []) {
                // Verify no PENDING chunks remain before retiring & unlinking old slab
                $pStmt = $pdo->prepare(
                    'SELECT COUNT(*) FROM chunks WHERE slab_id = :sid AND state IN (\'COMMITTED\', \'PENDING\')'
                );
                $pStmt->execute([':sid' => $srcSlabId]);
                if ((int) $pStmt->fetchColumn() === 0) {
                    $this->retireAndUnlinkSlab($pdo, $srcSlabId, (string) $sourceSlab['file_path']);
                }
                continue;
            }

            if (!is_file($srcAbsPath)) {
                Http::log('governor', 'critical', 'Source slab missing during compaction', [
                    'slab_id' => $srcSlabId,
                    'path' => $sourceSlab['file_path'],
                ]);
                return;
            }

            $srcFp = fopen($srcAbsPath, 'rb');
            if ($srcFp === false) {
                throw new RuntimeException("Unable to open source slab for compaction: {$sourceSlab['file_path']}");
            }

            try {
                $movedPlan = []; // list<{chunk_id, dst_slab_id, dst_offset, byte_length}>
                $dstHandles = []; // slab_id => resource

                try {
                    foreach ($batch as $chunk) {
                        if (!$this->hasBudget() && $movedPlan !== []) {
                            break;
                        }

                        $chunkIdRaw = (string) $chunk['id'];
                        $srcOffset = (int) $chunk['byte_offset'];
                        $frameLength = (int) $chunk['byte_length'];
                        $expectedCrc = (int) $chunk['frame_crc32'];

                        // Verify source frame CRC32C BEFORE reserving destination slab space (prevents infinite disk growth on bit-rot!)
                        $preCheck = FrameCodec::verifyFrameAt($srcFp, $srcOffset, $frameLength, $expectedCrc, $chunkIdRaw);
                        if (!$preCheck['valid']) {
                            $this->recordBitRotAlert($srcSlabId, $chunkIdRaw, (string) ($preCheck['reason'] ?? 'Bit-rot detected before compaction'));
                            // Quarantine this slab back to SEALED and record last_scrubbed_at so compaction moves on instead of looping forever
                            $pdo->prepare('UPDATE slabs SET state = \'SEALED\', last_scrubbed_at = UTC_TIMESTAMP() WHERE id = :id')
                                ->execute([':id' => $srcSlabId]);
                            break;
                        }

                        // Reserve destination offset in an ACTIVE Tier 1 slab != source slab
                        $dest = $this->reserveCompactionDestination($pdo, $srcSlabId, $frameLength);
                        $dstSlabId = $dest['id'];
                        $dstOffset = $dest['byte_offset'];
                        $dstAbsPath = SlabManager::resolveSlabPath($dest['file_path']);

                        if (!isset($dstHandles[$dstSlabId])) {
                            if (!is_file($dstAbsPath)) {
                                SlabManager::initializeSlabFile($dstSlabId, 1, $dest['file_path']);
                            }
                            $dfp = fopen($dstAbsPath, 'r+b');
                            if ($dfp === false) {
                                throw new RuntimeException("Unable to open destination slab: {$dest['file_path']}");
                            }
                            $dstHandles[$dstSlabId] = $dfp;
                        }

                        // Copy verified VPK1 frame in 64 KB buffers with second pass CRC32C check
                        FrameCodec::copyAndVerifyFrame(
                            $srcFp,
                            $srcOffset,
                            $dstHandles[$dstSlabId],
                            $dstOffset,
                            $frameLength,
                            $expectedCrc,
                            $chunkIdRaw
                        );

                        $this->bytesProcessed += $frameLength;
                        $movedPlan[] = [
                            'chunk_id' => $chunkIdRaw,
                            'dst_slab_id' => $dstSlabId,
                            'dst_offset' => $dstOffset,
                            'byte_length' => $frameLength,
                        ];
                    }

                    // Flush all destination slab buffers to OS page cache before SQL pointer swap
                    foreach ($dstHandles as $dfp) {
                        fflush($dfp);
                    }
                } finally {
                    foreach ($dstHandles as $dfp) {
                        fclose($dfp);
                    }
                }

                if ($movedPlan === []) {
                    return;
                }

                // Atomic SQL batch pointer switch for all verified copied frames
                $batchMovedBytes = Connection::transactionWithRetry(
                    static function (PDO $tx) use ($srcSlabId, $movedPlan): int {
                        $updChunk = $tx->prepare(
                            'UPDATE chunks SET slab_id = :dst_sid, byte_offset = :dst_off ' .
                            'WHERE id = :cid AND slab_id = :src_sid AND state = \'COMMITTED\''
                        );
                        $movedTotal = 0;
                        $addedByDst = [];

                        foreach ($movedPlan as $item) {
                            $updChunk->bindValue(':dst_sid', $item['dst_slab_id'], PDO::PARAM_INT);
                            $updChunk->bindValue(':dst_off', $item['dst_offset'], PDO::PARAM_INT);
                            $updChunk->bindValue(':cid', $item['chunk_id'], PDO::PARAM_LOB);
                            $updChunk->bindValue(':src_sid', $srcSlabId, PDO::PARAM_INT);
                            $updChunk->execute();

                            if ($updChunk->rowCount() === 1) {
                                $len = $item['byte_length'];
                                $movedTotal += $len;
                                $dstSid = $item['dst_slab_id'];
                                $addedByDst[$dstSid] = ($addedByDst[$dstSid] ?? 0) + $len;
                            } else {
                                // Chunk was deleted/shredded concurrently while copying -> mark copied dst slot dead
                                $tx->prepare('UPDATE slabs SET dead_bytes = dead_bytes + :len WHERE id = :sid')
                                    ->execute([':len' => $item['byte_length'], ':sid' => $item['dst_slab_id']]);
                            }
                        }

                        if ($movedTotal > 0) {
                            $tx->prepare(
                                'UPDATE slabs ' .
                                'SET live_bytes = CASE WHEN live_bytes >= :m1 THEN live_bytes - :m2 ELSE 0 END, ' .
                                '    dead_bytes = dead_bytes + :m3 ' .
                                'WHERE id = :sid'
                            )->execute([
                                ':m1' => $movedTotal,
                                ':m2' => $movedTotal,
                                ':m3' => $movedTotal,
                                ':sid' => $srcSlabId,
                            ]);
                        }

                        $updDst = $tx->prepare('UPDATE slabs SET live_bytes = live_bytes + :len WHERE id = :sid');
                        foreach ($addedByDst as $dstSid => $bytes) {
                            $updDst->execute([':len' => $bytes, ':sid' => $dstSid]);
                        }

                        return $movedTotal;
                    }
                );

                $this->report['compacted_chunks'] += count($movedPlan);
                $this->report['compacted_bytes'] += $batchMovedBytes;
            } finally {
                fclose($srcFp);
            }
        }
    }

    /**
     * Priority D: Incremental CRC32C Bit-Rot Scrubbing of the least-recently scrubbed slab.
     */
    private function runTaskBitRotScrubbing(PDO $pdo): void
    {
        $cursorMetric = Connection::getMetric('governor_scrub_cursor');
        $targetSlab = null;
        $startAfterOffset = -1;

        if ($cursorMetric !== null && preg_match('/^(\d+):(\d+)$/', $cursorMetric, $m)) {
            $resumeSlabId = (int) $m[1];
            $startAfterOffset = (int) $m[2];
            $stmt = $pdo->prepare('SELECT * FROM slabs WHERE id = :id AND state != \'RETIRED\' LIMIT 1');
            $stmt->execute([':id' => $resumeSlabId]);
            $row = $stmt->fetch();
            if ($row !== false) {
                $targetSlab = $row;
            } else {
                Connection::setMetric('governor_scrub_cursor', '');
                $startAfterOffset = -1;
            }
        }

        if ($targetSlab === null) {
            $stmt = $pdo->query(
                'SELECT * FROM slabs ' .
                'WHERE state IN (\'ACTIVE\', \'SEALED\') AND live_bytes > 0 ' .
                'ORDER BY (last_scrubbed_at IS NOT NULL) ASC, last_scrubbed_at ASC, id ASC ' .
                'LIMIT 1'
            );
            $row = $stmt->fetch();
            if ($row === false) {
                return;
            }
            $targetSlab = $row;
            $startAfterOffset = -1;
        }

        $slabId = (int) $targetSlab['id'];
        $absPath = SlabManager::resolveSlabPath((string) $targetSlab['file_path']);
        if (!is_file($absPath)) {
            $this->recordBitRotAlert($slabId, str_repeat("\0", 16), 'Slab file missing from disk during scrub.');
            return;
        }

        $fp = fopen($absPath, 'rb');
        if ($fp === false) {
            throw new RuntimeException("Unable to open slab for scrubbing: {$targetSlab['file_path']}");
        }

        try {
            $lastVerifiedOffset = $startAfterOffset;
            $completedSlab = false;

            while ($this->hasBudget()) {
                $cStmt = $pdo->prepare(
                    'SELECT id, byte_offset, byte_length, frame_crc32 ' .
                    'FROM chunks ' .
                    'WHERE slab_id = :sid AND state = \'COMMITTED\' AND byte_offset > :after_off ' .
                    'ORDER BY byte_offset ASC LIMIT 20'
                );
                $cStmt->bindValue(':sid', $slabId, PDO::PARAM_INT);
                $cStmt->bindValue(':after_off', $lastVerifiedOffset, PDO::PARAM_INT);
                $cStmt->execute();
                $chunks = $cStmt->fetchAll();

                if ($chunks === []) {
                    $completedSlab = true;
                    break;
                }

                foreach ($chunks as $ch) {
                    if (!$this->hasBudget()) {
                        break 2;
                    }

                    $off = (int) $ch['byte_offset'];
                    $len = (int) $ch['byte_length'];
                    $crc = (int) $ch['frame_crc32'];
                    $cid = (string) $ch['id'];

                    $res = FrameCodec::verifyFrameAt($fp, $off, $len, $crc, $cid);
                    $this->bytesProcessed += $len;
                    $this->report['scrubbed_chunks']++;
                    $this->report['scrubbed_bytes'] += $len;
                    $lastVerifiedOffset = $off;

                    if (!$res['valid']) {
                        $this->recordBitRotAlert($slabId, $cid, (string) ($res['reason'] ?? 'Unknown CRC32C mismatch'));
                    }
                }
            }

            if ($completedSlab) {
                $pdo->prepare('UPDATE slabs SET last_scrubbed_at = UTC_TIMESTAMP() WHERE id = :id')
                    ->execute([':id' => $slabId]);
                Connection::setMetric('governor_scrub_cursor', '');
            } else {
                Connection::setMetric('governor_scrub_cursor', "{$slabId}:{$lastVerifiedOffset}");
            }
        } finally {
            fclose($fp);
        }
    }

    /**
     * @return array<string, mixed>|null
     */
    private function selectCompactionCandidate(PDO $pdo): ?array
    {
        // 1. Resume any slab already in COMPACTING state
        $resuming = $pdo->query(
            'SELECT * FROM slabs WHERE tier = 1 AND state = \'COMPACTING\' ORDER BY id ASC LIMIT 1'
        )->fetch();
        if ($resuming !== false) {
            return $resuming;
        }

        // 2. Promote the most fragmented SEALED Tier 1 slab meeting dead_ratio >= 0.30
        $stmt = $pdo->prepare(
            'SELECT * FROM slabs ' .
            'WHERE tier = 1 AND state = \'SEALED\' AND (live_bytes + dead_bytes) > 0 ' .
            '  AND (dead_bytes / (live_bytes + dead_bytes)) >= :ratio ' .
            'ORDER BY (dead_bytes / (live_bytes + dead_bytes)) DESC, id ASC ' .
            'LIMIT 1'
        );
        $stmt->execute([':ratio' => $this->compactDeadRatio]);
        $candidate = $stmt->fetch();

        if ($candidate === false) {
            return null;
        }

        $upd = $pdo->prepare('UPDATE slabs SET state = \'COMPACTING\' WHERE id = :id AND state = \'SEALED\'');
        $upd->execute([':id' => (int) $candidate['id']]);
        if ($upd->rowCount() !== 1) {
            return null;
        }

        $candidate['state'] = 'COMPACTING';
        return $candidate;
    }

    /**
     * @return array{id: int, file_path: string, byte_offset: int}
     */
    private function reserveCompactionDestination(PDO $pdo, int $excludeSlabId, int $frameLength): array
    {
        return Connection::transactionWithRetry(static function (PDO $tx) use ($excludeSlabId, $frameLength): array {
            $maxSize = Env::slabMaxSizeBytes();
            $stmt = $tx->prepare(
                'SELECT * FROM slabs ' .
                'WHERE tier = 1 AND state = \'ACTIVE\' AND id != :excl ' .
                'ORDER BY id ASC LIMIT 1 FOR UPDATE'
            );
            $stmt->execute([':excl' => $excludeSlabId]);
            $slab = $stmt->fetch();

            if ($slab !== false) {
                $cursor = (int) $slab['write_cursor'];
                if ($cursor + $frameLength > $maxSize && $cursor > Env::SLAB_HEADER_SIZE) {
                    $tx->prepare('UPDATE slabs SET state = \'SEALED\' WHERE id = :id')
                        ->execute([':id' => (int) $slab['id']]);
                    $slab = false;
                }
            }

            if ($slab === false) {
                $slab = SlabManager::createSlab($tx, 1);
            }

            $dstId = (int) $slab['id'];
            $offset = (int) $slab['write_cursor'];
            $newCursor = $offset + $frameLength;
            $shouldSeal = $newCursor >= $maxSize;

            $tx->prepare('UPDATE slabs SET write_cursor = :cur, state = :st WHERE id = :id')->execute([
                ':cur' => $newCursor,
                ':st' => $shouldSeal ? 'SEALED' : 'ACTIVE',
                ':id' => $dstId,
            ]);

            return [
                'id' => $dstId,
                'file_path' => (string) $slab['file_path'],
                'byte_offset' => $offset,
            ];
        });
    }

    /**
     * Unlink RETIRED Tier 1 slabs only after a 5-minute grace cooldown so in-flight downloads never hit SLAB_MISSING.
     */
    private function unlinkCooledRetiredTier1Slabs(PDO $pdo): void
    {
        $rows = $pdo->query(
            'SELECT id, file_path FROM slabs ' .
            'WHERE tier = 1 AND state = \'RETIRED\' ' .
            '  AND (last_scrubbed_at IS NULL OR last_scrubbed_at <= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 5 MINUTE)) ' .
            'LIMIT 20'
        )->fetchAll();

        foreach ($rows as $row) {
            SlabManager::unlinkSlabFiles([(string) $row['file_path']]);
        }
    }

    private function retireEmptyTier1Slabs(PDO $pdo): void
    {
        $rows = $pdo->query(
            'SELECT s.id, s.file_path FROM slabs s ' .
            'WHERE s.tier = 1 AND s.state IN (\'SEALED\', \'COMPACTING\') ' .
            '  AND NOT EXISTS (SELECT 1 FROM chunks c WHERE c.slab_id = s.id AND c.state IN (\'COMMITTED\', \'PENDING\')) ' .
            'LIMIT 20'
        )->fetchAll();

        foreach ($rows as $row) {
            $this->retireAndUnlinkSlab($pdo, (int) $row['id'], (string) $row['file_path']);
        }
    }

    private function retireAndUnlinkSlab(PDO $pdo, int $slabId, string $relPath): void
    {
        // Mark RETIRED and stamp cooldown timestamp; physical unlink occurs safely on next tick after 5-min grace
        $retired = Connection::transactionWithRetry(static function (PDO $tx) use ($slabId): bool {
            $chk = $tx->prepare(
                'SELECT COUNT(*) FROM chunks WHERE slab_id = :sid AND state IN (\'COMMITTED\', \'PENDING\')'
            );
            $chk->execute([':sid' => $slabId]);
            if ((int) $chk->fetchColumn() > 0) {
                return false;
            }
            $upd = $tx->prepare(
                'UPDATE slabs SET state = \'RETIRED\', live_bytes = 0, last_scrubbed_at = UTC_TIMESTAMP() WHERE id = :id'
            );
            $upd->execute([':id' => $slabId]);
            return true;
        });

        if ($retired) {
            $this->report['retired_slabs']++;
        }
    }

    private function recordBitRotAlert(int $slabId, string $chunkIdRaw16, string $reason): void
    {
        $this->report['bitrot_errors']++;
        $chunkUuid = strlen($chunkIdRaw16) === 16 ? Uuid::toString($chunkIdRaw16) : bin2hex($chunkIdRaw16);

        Http::log('governor', 'critical', 'BIT-ROT INTEGRITY FAILURE DETECTED', [
            'slab_id' => $slabId,
            'chunk_id' => $chunkUuid,
            'reason' => $reason,
        ]);

        try {
            $prev = (int) (Connection::getMetric('bitrot_errors_count') ?? '0');
            Connection::setMetric('bitrot_errors_count', (string) ($prev + 1));
            Connection::setMetric('last_bitrot_alert', gmdate('Y-m-d H:i:s') . " slab={$slabId} chunk={$chunkUuid}");
        } catch (Throwable) {
            // Non-fatal
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function finish(string $status, ?string $skipReason): array
    {
        $this->report['status'] = $status;
        $this->report['skip_reason'] = $skipReason;
        $this->report['duration_ms'] = (int) round((microtime(true) - $this->startTime) * 1000);
        $this->report['peak_memory_mb'] = round(memory_get_peak_usage(true) / (1024 * 1024), 2);

        try {
            Connection::setMetric('governor_last_run_at', gmdate('Y-m-d H:i:s'));
            Connection::setMetric('governor_last_status', $skipReason !== null ? "{$status}:{$skipReason}" : $status);
            $summary = json_encode([
                'shredded_nodes' => $this->report['shredded_nodes'],
                'shredded_shares' => $this->report['shredded_shares'],
                'orphans_cleaned' => $this->report['orphans_cleaned'],
                'compacted_chunks' => $this->report['compacted_chunks'],
                'retired_slabs' => $this->report['retired_slabs'],
                'scrubbed_chunks' => $this->report['scrubbed_chunks'],
                'bitrot_errors' => $this->report['bitrot_errors'],
                'ms' => $this->report['duration_ms'],
                'ram_mb' => $this->report['peak_memory_mb'],
            ], JSON_UNESCAPED_SLASHES) ?: '{}';
            Connection::setMetric('governor_last_summary', substr($summary, 0, 255));
        } catch (Throwable) {
            // Do not fail exit if DB was unavailable during early skip
        }

        Http::log('governor', $status === 'error' ? 'error' : 'info', 'Governor tick finished', $this->report);
        return $this->report;
    }
}
