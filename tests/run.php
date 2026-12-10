<?php

declare(strict_types=1);

/**
 * VaultX — dependency-free unit tests (no PHPUnit, no database required).
 *
 *   php tests/run.php
 *
 * Covers the pieces that can be verified without MySQL: TOTP (RFC 6238 vectors),
 * the VPK1 binary frame codec (write / verify / bit-rot detection / ranged read),
 * and a static guard against CLI-only constants in web-reachable code.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Forbidden: CLI only.');
}

define('VAULTX_ROOT', dirname(__DIR__));
require VAULTX_ROOT . '/src/bootstrap.php';

use VaultX\Security\Totp;
use VaultX\Storage\FrameCodec;

$passed = 0;
$failed = 0;

function check(string $name, bool $condition): void
{
    global $passed, $failed;
    if ($condition) {
        $passed++;
        echo "  PASS  {$name}\n";
    } else {
        $failed++;
        echo "  FAIL  {$name}\n";
    }
}

function throws(callable $fn): bool
{
    try {
        $fn();
        return false;
    } catch (Throwable) {
        return true;
    }
}

// ---------------------------------------------------------------------------
echo "TOTP (RFC 6238)\n";
// Secret = ASCII "12345678901234567890" (RFC 6238 Appendix B, SHA-1)
$secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
check('code for T=59 (step 1) is 287082', Totp::codeForStep($secret, 1) === '287082');
check('code for T=1111111109 is 081804', Totp::codeForStep($secret, intdiv(1111111109, 30)) === '081804');
check('valid code is accepted and returns its step', Totp::verify($secret, '287082', 0, 59) === 1);
check('replay of an already-used step is rejected', Totp::verify($secret, '287082', 1, 59) === null);
check('wrong code is rejected', Totp::verify($secret, '000000', 0, 59) === null);

$serverKey = bin2hex(random_bytes(32));
$stored = Totp::encryptSecretForStorage($secret, $serverKey);
check('secret survives at-rest encryption round trip', Totp::decryptSecretFromStorage($stored, $serverKey) === $secret);
check('secret cannot be decrypted with a different key', throws(
    static fn () => Totp::decryptSecretFromStorage($stored, bin2hex(random_bytes(32)))
));
check('base32 round trip', Totp::base32Decode(Totp::base32Encode("\x00\x01hello\xff")) === "\x00\x01hello\xff");

// ---------------------------------------------------------------------------
echo "VPK1 frame codec\n";
$chunkId = random_bytes(16);
$iv = random_bytes(12);
$payloadLen = 200_000; // spans several 64 KB buffers
$body = random_bytes($payloadLen + 16); // ciphertext || GCM tag (opaque to the server)
$offset = 16; // slab header size

$slab = fopen('php://temp/maxmemory:8388608', 'w+b');
fwrite($slab, str_repeat("\0", $offset));
$in = fopen('php://temp', 'w+b');
fwrite($in, $body);
rewind($in);

$crc = FrameCodec::streamWriteFrame($in, $slab, $offset, $payloadLen, $chunkId, $iv);
$frameLen = FrameCodec::frameLengthForStored($payloadLen);

check('frame length = payload + 57 B fixed overhead', $frameLen === $payloadLen + 57);
$verdict = FrameCodec::verifyFrameAt($slab, $offset, $frameLen, $crc, $chunkId);
check('freshly written frame verifies', $verdict['valid'] === true);
check('wrong expected chunk id is rejected', FrameCodec::verifyFrameAt($slab, $offset, $frameLen, $crc, random_bytes(16))['valid'] === false);

// Ranged read returns exactly the stored bytes
$out = fopen('php://temp', 'w+b');
FrameCodec::streamPayloadRange($slab, $offset, $frameLen, $chunkId, 1000, 5000, $out);
rewind($out);
check('ranged read returns the exact stored bytes', stream_get_contents($out) === substr($body, 1000, 5000));

// Flip a single bit in the middle of the payload: bit-rot must be detected without any key
$flipAt = $offset + 37 + 100_000;
fseek($slab, $flipAt);
$orig = fread($slab, 1);
fseek($slab, $flipAt);
fwrite($slab, chr(ord($orig) ^ 0x01));
$rotten = FrameCodec::verifyFrameAt($slab, $offset, $frameLen, $crc, $chunkId);
check('single flipped bit is detected as bit-rot', $rotten['valid'] === false);

// Truncated upload must be refused (never commit a short frame)
$short = fopen('php://temp', 'w+b');
fwrite($short, substr($body, 0, 1000));
rewind($short);
$slab2 = fopen('php://temp', 'w+b');
check('truncated upload stream is rejected', throws(
    static fn () => FrameCodec::streamWriteFrame($short, $slab2, 0, $payloadLen, $chunkId, $iv)
));

// ---------------------------------------------------------------------------
echo "Static guards\n";
// Regression: STDOUT/STDERR/STDIN exist only under the CLI SAPI. Using them in code that
// runs under Apache/FPM crashes with "Undefined constant" (this once broke every download).
$offenders = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(VAULTX_ROOT . '/src', FilesystemIterator::SKIP_DOTS));
foreach ($it as $file) {
    if ($file->getExtension() !== 'php') {
        continue;
    }
    foreach (token_get_all((string) file_get_contents($file->getPathname())) as $tok) {
        if (is_array($tok) && $tok[0] === T_STRING && in_array($tok[1], ['STDIN', 'STDOUT', 'STDERR'], true)) {
            $offenders[] = substr($file->getPathname(), strlen(VAULTX_ROOT) + 1) . ':' . $tok[2];
        }
    }
}
check('no CLI-only constants (STDIN/STDOUT/STDERR) in src/' . ($offenders ? ' -> ' . implode(', ', $offenders) : ''), $offenders === []);

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
