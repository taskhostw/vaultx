<?php

declare(strict_types=1);

namespace VaultX\Storage;

use RuntimeException;
use VaultX\Config\Env;

/**
 * Binary VPK1 Frame Codec & Streaming CRC32C Engine.
 *
 * Frame layout (57 bytes total overhead):
 * +------------+-----------+----------+------------+----------+-------------------+------------+----------+
 * | Magic (4B) | Flags(1B) | Len (4B) | Chunk UUID | IV/Nonce | Encrypted Payload | GCM Tag    | CRC32C   |
 * | "VPK1"     | 0x01      | uint32BE | (16B raw)  | (12B)    | (N Bytes)         | (16B)      | (4B BE)  |
 * +------------+-----------+----------+------------+----------+-------------------+------------+----------+
 *
 * Slab file header (16 bytes, matching slabs.write_cursor DEFAULT 16):
 * +------------+------------+----------+------------+--------------+
 * | Magic (4B) | Version(1B)| Tier(1B) | SlabID(4B) | Reserved(6B) |
 * | "VPSL"     | 0x01       | 1 or 2   | uint32BE   | 0x00 * 6     |
 * +------------+------------+----------+------------+--------------+
 */
final class FrameCodec
{
    public const int HEADER_SIZE = 37;           // 4 + 1 + 4 + 16 + 12
    public const int GCM_TAG_SIZE = 16;          // AES-256-GCM authentication tag
    public const int CRC_SIZE = 4;               // CRC32C (Castagnoli) uint32BE
    public const int OVERHEAD = 57;              // HEADER_SIZE + GCM_TAG_SIZE + CRC_SIZE
    public const int FLAG_AES_GCM = 0x01;        // Raw plaintext encrypted with AES-256-GCM
    public const int FLAG_COMPRESSED_GZIP = 0x02;// Bitmask: plaintext compressed with GZIP before encryption
    public const int FLAG_AES_GCM_GZIP = 0x03;   // FLAG_AES_GCM | FLAG_COMPRESSED_GZIP
    public const int SLAB_VERSION = 0x01;

    public static function frameLengthForStored(int $storedPayloadLength): int
    {
        if ($storedPayloadLength < 0) {
            throw new RuntimeException('Stored payload length cannot be negative.');
        }
        return $storedPayloadLength + self::OVERHEAD;
    }

    public static function frameLengthForPlain(int $plainLength): int
    {
        return self::frameLengthForStored($plainLength);
    }

    public static function cipherWithTagLength(int $storedPayloadLength): int
    {
        if ($storedPayloadLength < 0) {
            throw new RuntimeException('Stored payload length cannot be negative.');
        }
        return $storedPayloadLength + self::GCM_TAG_SIZE;
    }

    public static function storedPayloadLengthFromFrame(int $frameLength): int
    {
        if ($frameLength < self::OVERHEAD) {
            throw new RuntimeException('Frame length is smaller than VPK1 overhead.');
        }
        return $frameLength - self::OVERHEAD;
    }

    /**
     * Build 16-byte slab file header.
     */
    public static function buildSlabHeader(int $slabId, int $tier): string
    {
        if ($slabId <= 0 || ($tier !== 1 && $tier !== 2)) {
            throw new RuntimeException('Invalid slabId or tier for slab header.');
        }

        return Env::SLAB_HEADER_MAGIC
            . pack('CC', self::SLAB_VERSION, $tier)
            . pack('N', $slabId)
            . "\x00\x00\x00\x00\x00\x00";
    }

    /**
     * Parse and validate a 16-byte slab file header.
     *
     * @return array{version: int, tier: int, slab_id: int}
     */
    public static function parseSlabHeader(string $header16): array
    {
        if (strlen($header16) !== Env::SLAB_HEADER_SIZE) {
            throw new RuntimeException('Invalid slab header size.');
        }
        if (substr($header16, 0, 4) !== Env::SLAB_HEADER_MAGIC) {
            throw new RuntimeException('Corrupt slab header magic.');
        }

        $meta = unpack('Cversion/Ctier/Nslab_id', substr($header16, 4, 6));
        if ($meta === false) {
            throw new RuntimeException('Failed to unpack slab header.');
        }

        return [
            'version' => (int) $meta['version'],
            'tier' => (int) $meta['tier'],
            'slab_id' => (int) $meta['slab_id'],
        ];
    }

    /**
     * Build 37-byte VPK1 frame header.
     */
    public static function buildHeader(
        int $payloadLen,
        string $chunkIdRaw16,
        string $ivRaw12,
        int $flags = self::FLAG_AES_GCM
    ): string {
        if ($payloadLen < 0 || $payloadLen > 0xFFFFFFFF) {
            throw new RuntimeException('Payload length out of uint32 range.');
        }
        if (strlen($chunkIdRaw16) !== 16) {
            throw new RuntimeException('Chunk UUID must be 16 raw bytes.');
        }
        if (strlen($ivRaw12) !== 12) {
            throw new RuntimeException('IV/Nonce must be 12 raw bytes.');
        }

        return Env::FRAME_MAGIC
            . chr($flags & 0xFF)
            . pack('N', $payloadLen)
            . $chunkIdRaw16
            . $ivRaw12;
    }

    /**
     * Parse and validate a 37-byte VPK1 frame header.
     *
     * @return array{flags: int, payload_len: int, chunk_id: string, iv: string, frame_length: int}
     */
    public static function parseHeader(string $header37): array
    {
        if (strlen($header37) !== self::HEADER_SIZE) {
            throw new RuntimeException('Truncated VPK1 frame header.');
        }
        if (substr($header37, 0, 4) !== Env::FRAME_MAGIC) {
            throw new RuntimeException('Invalid VPK1 frame magic bytes.');
        }

        $unpacked = unpack('Cflags/Npayload_len', substr($header37, 4, 5));
        if ($unpacked === false) {
            throw new RuntimeException('Failed to unpack VPK1 frame header.');
        }

        $payloadLen = (int) $unpacked['payload_len'];

        return [
            'flags' => (int) $unpacked['flags'],
            'payload_len' => $payloadLen,
            'chunk_id' => substr($header37, 9, 16),
            'iv' => substr($header37, 25, 12),
            'frame_length' => $payloadLen + self::OVERHEAD,
        ];
    }

    /**
     * Stream-write an entire VPK1 frame directly to the pre-reserved slab offset in 64 KB buffers.
     * Input stream must supply exact (storedPayloadLength + 16) bytes: encrypted_payload || gcm_tag.
     *
     * @param resource $inputStream Readable stream (e.g., php://input)
     * @param resource $slabFp      Read/write binary handle (r+b) to .vpack slab file
     * @param int      $flags       FrameCodec::FLAG_AES_GCM (0x01) or FLAG_AES_GCM_GZIP (0x03)
     * @return int Unsigned 32-bit CRC32C checksum covering Header(37B) + Payload(N) + GCM Tag(16B)
     */
    public static function streamWriteFrame(
        $inputStream,
        $slabFp,
        int $byteOffset,
        int $storedPayloadLength,
        string $chunkIdRaw16,
        string $ivRaw12,
        int $flags = self::FLAG_AES_GCM
    ): int {
        if ($flags !== self::FLAG_AES_GCM && $flags !== self::FLAG_AES_GCM_GZIP) {
            throw new RuntimeException("Unsupported VPK1 frame flags: {$flags}.");
        }
        $expectedBodyBytes = self::cipherWithTagLength($storedPayloadLength);
        $header = self::buildHeader($storedPayloadLength, $chunkIdRaw16, $ivRaw12, $flags);

        if (fseek($slabFp, $byteOffset, SEEK_SET) !== 0) {
            throw new RuntimeException("fseek() failed at offset {$byteOffset}.");
        }

        $crcCtx = hash_init('crc32c');
        hash_update($crcCtx, $header);
        self::writeAll($slabFp, $header);

        $remaining = $expectedBodyBytes;
        $bufSize = Env::STREAM_BUFFER_SIZE;

        while ($remaining > 0) {
            $toRead = min($bufSize, $remaining);
            $buf = fread($inputStream, $toRead);
            if ($buf === false) {
                throw new RuntimeException('Failed reading encrypted chunk stream.');
            }
            if ($buf === '') {
                break;
            }

            hash_update($crcCtx, $buf);
            self::writeAll($slabFp, $buf);
            $remaining -= strlen($buf);
        }

        if ($remaining !== 0) {
            $received = $expectedBodyBytes - $remaining;
            throw new RuntimeException(
                "Incomplete chunk upload stream: expected {$expectedBodyBytes} bytes, received {$received} bytes."
            );
        }

        // Ensure client did not send unexpected trailing bytes beyond declared length
        $extra = fread($inputStream, 1);
        if ($extra !== false && $extra !== '') {
            throw new RuntimeException('Upload stream exceeded declared Content-Length / X-Plain-Length.');
        }

        $crcBin = hash_final($crcCtx, true); // 4 bytes big-endian
        $crcUnpacked = unpack('Ncrc', $crcBin);
        if ($crcUnpacked === false) {
            throw new RuntimeException('Failed to unpack CRC32C digest.');
        }
        $crcUint32 = (int) $crcUnpacked['crc'];

        self::writeAll($slabFp, $crcBin);
        if (!fflush($slabFp)) {
            throw new RuntimeException('fflush() failed after writing VPK1 frame.');
        }

        return $crcUint32;
    }

    /**
     * Verify VPK1 frame integrity at a given slab offset using 64 KB streaming CRC32C (bit-rot detection).
     *
     * @param resource $slabFp
     * @return array{valid: bool, reason: ?string, computed_crc32: int, stored_crc32: int, header: ?array<string, mixed>}
     */
    public static function verifyFrameAt(
        $slabFp,
        int $byteOffset,
        int $expectedFrameLength,
        ?int $expectedCrc32 = null,
        ?string $expectedChunkIdRaw16 = null
    ): array {
        if ($expectedFrameLength < self::OVERHEAD) {
            return [
                'valid' => false,
                'reason' => 'Expected frame length is smaller than VPK1 overhead.',
                'computed_crc32' => 0,
                'stored_crc32' => 0,
                'header' => null,
            ];
        }

        if (fseek($slabFp, $byteOffset, SEEK_SET) !== 0) {
            return [
                'valid' => false,
                'reason' => "fseek() failed at offset {$byteOffset}.",
                'computed_crc32' => 0,
                'stored_crc32' => 0,
                'header' => null,
            ];
        }

        $headerBytes = self::readExact($slabFp, self::HEADER_SIZE);
        if ($headerBytes === null) {
            return [
                'valid' => false,
                'reason' => 'Unexpected EOF reading VPK1 header.',
                'computed_crc32' => 0,
                'stored_crc32' => 0,
                'header' => null,
            ];
        }

        try {
            $header = self::parseHeader($headerBytes);
        } catch (RuntimeException $e) {
            return [
                'valid' => false,
                'reason' => $e->getMessage(),
                'computed_crc32' => 0,
                'stored_crc32' => 0,
                'header' => null,
            ];
        }

        if ($header['frame_length'] !== $expectedFrameLength) {
            return [
                'valid' => false,
                'reason' => "Frame length mismatch: header={$header['frame_length']}, expected={$expectedFrameLength}.",
                'computed_crc32' => 0,
                'stored_crc32' => 0,
                'header' => $header,
            ];
        }

        if ($expectedChunkIdRaw16 !== null && !hash_equals($expectedChunkIdRaw16, $header['chunk_id'])) {
            return [
                'valid' => false,
                'reason' => 'Frame Chunk UUID mismatch.',
                'computed_crc32' => 0,
                'stored_crc32' => 0,
                'header' => $header,
            ];
        }

        $crcCtx = hash_init('crc32c');
        hash_update($crcCtx, $headerBytes);

        $bodyBytes = $header['payload_len'] + self::GCM_TAG_SIZE;
        $remaining = $bodyBytes;
        $bufSize = Env::STREAM_BUFFER_SIZE;

        while ($remaining > 0) {
            $toRead = min($bufSize, $remaining);
            $buf = fread($slabFp, $toRead);
            if ($buf === false || $buf === '') {
                return [
                    'valid' => false,
                    'reason' => 'Unexpected EOF reading frame payload.',
                    'computed_crc32' => 0,
                    'stored_crc32' => 0,
                    'header' => $header,
                ];
            }
            hash_update($crcCtx, $buf);
            $remaining -= strlen($buf);
        }

        $crcTrailer = self::readExact($slabFp, self::CRC_SIZE);
        if ($crcTrailer === null) {
            return [
                'valid' => false,
                'reason' => 'Unexpected EOF reading CRC32C trailer.',
                'computed_crc32' => 0,
                'stored_crc32' => 0,
                'header' => $header,
            ];
        }

        $stored = (int) (unpack('Ncrc', $crcTrailer)['crc'] ?? 0);
        $computed = (int) (unpack('Ncrc', hash_final($crcCtx, true))['crc'] ?? 0);

        if ($stored !== $computed) {
            return [
                'valid' => false,
                'reason' => sprintf('Bit-rot detected: stored CRC32C=0x%08X != computed=0x%08X.', $stored, $computed),
                'computed_crc32' => $computed,
                'stored_crc32' => $stored,
                'header' => $header,
            ];
        }

        if ($expectedCrc32 !== null && $computed !== $expectedCrc32) {
            return [
                'valid' => false,
                'reason' => sprintf('DB CRC32C mismatch: db=0x%08X != disk=0x%08X.', $expectedCrc32, $computed),
                'computed_crc32' => $computed,
                'stored_crc32' => $stored,
                'header' => $header,
            ];
        }

        return [
            'valid' => true,
            'reason' => null,
            'computed_crc32' => $computed,
            'stored_crc32' => $stored,
            'header' => $header,
        ];
    }

    /**
     * Copy a complete VPK1 frame from source slab to destination slab using 64 KB buffers
     * while verifying CRC32C on the fly (used by Governor Copy-on-Write compaction).
     *
     * @param resource $srcFp
     * @param resource $dstFp
     */
    public static function copyAndVerifyFrame(
        $srcFp,
        int $srcOffset,
        $dstFp,
        int $dstOffset,
        int $frameLength,
        int $expectedCrc32,
        string $expectedChunkIdRaw16
    ): void {
        if ($frameLength < self::OVERHEAD) {
            throw new RuntimeException('Invalid frame length for copy.');
        }
        if (fseek($srcFp, $srcOffset, SEEK_SET) !== 0) {
            throw new RuntimeException("Source fseek() failed at {$srcOffset}.");
        }
        if (fseek($dstFp, $dstOffset, SEEK_SET) !== 0) {
            throw new RuntimeException("Destination fseek() failed at {$dstOffset}.");
        }

        $headerBytes = self::readExact($srcFp, self::HEADER_SIZE);
        if ($headerBytes === null) {
            throw new RuntimeException('Unexpected EOF reading source frame header.');
        }

        $header = self::parseHeader($headerBytes);
        if ($header['frame_length'] !== $frameLength || !hash_equals($expectedChunkIdRaw16, $header['chunk_id'])) {
            throw new RuntimeException('Source frame header verification failed during compaction.');
        }

        $crcCtx = hash_init('crc32c');
        hash_update($crcCtx, $headerBytes);
        self::writeAll($dstFp, $headerBytes);

        $remaining = $frameLength - self::HEADER_SIZE - self::CRC_SIZE;
        $bufSize = Env::STREAM_BUFFER_SIZE;

        while ($remaining > 0) {
            $buf = fread($srcFp, min($bufSize, $remaining));
            if ($buf === false || $buf === '') {
                throw new RuntimeException('Unexpected EOF copying frame payload.');
            }
            hash_update($crcCtx, $buf);
            self::writeAll($dstFp, $buf);
            $remaining -= strlen($buf);
        }

        $trailer = self::readExact($srcFp, self::CRC_SIZE);
        if ($trailer === null) {
            throw new RuntimeException('Unexpected EOF reading source frame CRC32C trailer.');
        }

        $storedCrc = (int) (unpack('Ncrc', $trailer)['crc'] ?? 0);
        $computedCrc = (int) (unpack('Ncrc', hash_final($crcCtx, true))['crc'] ?? 0);

        if ($storedCrc !== $computedCrc || $computedCrc !== $expectedCrc32) {
            throw new RuntimeException(
                sprintf(
                    'CRC32C verification failed during compaction (stored=0x%08X, computed=0x%08X, db=0x%08X).',
                    $storedCrc,
                    $computedCrc,
                    $expectedCrc32
                )
            );
        }

        self::writeAll($dstFp, $trailer);
    }

    /**
     * Stream encrypted payload + GCM tag (or byte range thereof) directly to an output stream in 64 KB chunks.
     *
     * @param resource $slabFp
     * @param resource $outStream
     */
    public static function streamPayloadRange(
        $slabFp,
        int $frameOffset,
        int $frameLength,
        string $expectedChunkIdRaw16,
        int $rangeStart,
        int $rangeLength,
        $outStream
    ): void {
        if (fseek($slabFp, $frameOffset, SEEK_SET) !== 0) {
            throw new RuntimeException("fseek() failed at frame offset {$frameOffset}.");
        }

        // O(1) header sanity check before streaming bytes to client
        $headerBytes = self::readExact($slabFp, self::HEADER_SIZE);
        if ($headerBytes === null) {
            throw new RuntimeException('Unable to read VPK1 frame header.');
        }
        $header = self::parseHeader($headerBytes);
        if ($header['frame_length'] !== $frameLength || !hash_equals($expectedChunkIdRaw16, $header['chunk_id'])) {
            throw new RuntimeException('Stored VPK1 frame header does not match chunk metadata.');
        }

        if ($rangeStart > 0) {
            if (fseek($slabFp, $frameOffset + self::HEADER_SIZE + $rangeStart, SEEK_SET) !== 0) {
                throw new RuntimeException('fseek() to requested range offset failed.');
            }
        }

        $remaining = $rangeLength;
        $bufSize = Env::STREAM_BUFFER_SIZE;

        while ($remaining > 0) {
            $chunk = fread($slabFp, min($bufSize, $remaining));
            if ($chunk === false || $chunk === '') {
                throw new RuntimeException('Unexpected EOF while streaming chunk data.');
            }

            self::writeAll($outStream, $chunk);
            // NOTE: STDOUT is only defined under the CLI SAPI, so detect php://output via stream metadata instead.
            if ((stream_get_meta_data($outStream)['uri'] ?? '') === 'php://output') {
                flush();
            }

            $remaining -= strlen($chunk);
            if (connection_aborted() === 1) {
                break;
            }
        }
    }

    /**
     * @param resource $fp
     */
    public static function writeAll($fp, string $data): void
    {
        $total = strlen($data);
        $written = 0;

        while ($written < $total) {
            $n = fwrite($fp, $written === 0 ? $data : substr($data, $written));
            if ($n === false || $n === 0) {
                throw new RuntimeException('Short write / disk I/O error writing to slab.');
            }
            $written += $n;
        }
    }

    /**
     * @param resource $fp
     */
    public static function readExact($fp, int $length): ?string
    {
        $buf = '';
        while (strlen($buf) < $length) {
            $part = fread($fp, $length - strlen($buf));
            if ($part === false || $part === '') {
                return null;
            }
            $buf .= $part;
        }
        return $buf;
    }
}
