#!/usr/bin/env php
<?php

declare(strict_types=1);

// VaultX — Governor Maintenance Engine CLI Cron Entry Point
//
// Recommended crontab (every 15 minutes):
//   */15 * * * * /usr/bin/php /path/to/vaultx/bin/governor.php >> /path/to/vaultx/storage/logs/cron.log 2>&1
//
// Manual options:
//   php bin/governor.php --force      Bypass 15-minute inactivity gate (manual admin run)
//   php bin/governor.php --dry-run    Check all safety gates without mutating data
//   php bin/governor.php --json       Emit JSON summary to stdout

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Forbidden: CLI only.\n");
}

require_once dirname(__DIR__) . DIRECTORY_SEPARATOR . 'src' . DIRECTORY_SEPARATOR . 'bootstrap.php';

use VaultX\Storage\Governor;

$opts = getopt('', ['force', 'dry-run', 'json']);
$force = array_key_exists('force', $opts);
$dryRun = array_key_exists('dry-run', $opts);
$asJson = array_key_exists('json', $opts);

$governor = new Governor();
$report = $governor->run($force, $dryRun);

if ($asJson) {
    fwrite(STDOUT, json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL);
} else {
    $status = (string) $report['status'];
    $reason = $report['skip_reason'] !== null ? " ({$report['skip_reason']})" : '';
    fwrite(
        STDOUT,
        sprintf(
            "[%s] VaultX Governor: %s%s | shredded=%d nodes/%d shares | orphans=%d | compacted=%d chunks (%d B) | retired=%d slabs | scrubbed=%d chunks | bitrot=%d | %d ms | %.2f MB RAM\n",
            gmdate('Y-m-d\TH:i:s\Z'),
            $status,
            $reason,
            (int) $report['shredded_nodes'],
            (int) $report['shredded_shares'],
            (int) $report['orphans_cleaned'],
            (int) $report['compacted_chunks'],
            (int) $report['compacted_bytes'],
            (int) $report['retired_slabs'],
            (int) $report['scrubbed_chunks'],
            (int) $report['bitrot_errors'],
            (int) $report['duration_ms'],
            (float) $report['peak_memory_mb']
        )
    );
}

exit($report['status'] === 'error' ? 1 : 0);
