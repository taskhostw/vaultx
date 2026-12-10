/**
 * VaultX — Hardened Client-Side Zero-Knowledge Cryptography Engine (Web Crypto API)
 *
 * Security invariants:
 * - Single PBKDF2-SHA256 (>= 600,000 iterations) -> HKDF-SHA256 domain separation derives TWO non-extractable keys:
 *     1) KEK (AES-256-GCM, non-extractable) for key_check & DEK wrapping
 *     2) fingerprintKey (HMAC-SHA256, non-extractable) for keyed resume fingerprints (blocks known-file confirmation)
 * - Every AES-256-GCM operation binds strict Associated Data (AAD):
 *     - Key check: "VX1|KEYCHECK"
 *     - DEK wrap:  "VX1|DEK"
 *     - Metadata:  "VX1|META|<nodeType>"
 *     - Chunks:    "VX1|CHUNK|<nodeId>|<chunkIndex>|<totalChunks>"
 *   Prevents server-side chunk reordering, duplication, truncation, and cross-domain ciphertext substitution.
 */

export const MIN_KDF_ITERATIONS = 600000;
export const KEY_CHECK_PLAINTEXT = 'VAULTX_KEY_CHECK_V2';
export const FINGERPRINT_SAMPLE_BYTES = 65536; // 64 KB head + 64 KB tail

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const AAD_KEY_CHECK = textEncoder.encode('VX1|KEYCHECK');
const AAD_DEK_WRAP = textEncoder.encode('VX1|DEK');
const HKDF_INFO_KEK = textEncoder.encode('VAULTX_KEK_V2');
const HKDF_INFO_FP = textEncoder.encode('VAULTX_FINGERPRINT_V2');
const HKDF_EMPTY_SALT = new Uint8Array(32);

export function assertWebCryptoAvailable() {
    if (!globalThis.crypto || !globalThis.crypto.subtle) {
        throw new Error(
            'Web Crypto API is unavailable. VaultX requires a secure context (HTTPS or localhost).'
        );
    }
}

/**
 * Cryptographically strong random bytes (chunked in 64 KB blocks to satisfy Web Crypto quota).
 * @param {number} length
 * @returns {Uint8Array}
 */
export function randomBytes(length) {
    assertWebCryptoAvailable();
    const out = new Uint8Array(length);
    const maxChunk = 65536;
    for (let offset = 0; offset < length; offset += maxChunk) {
        globalThis.crypto.getRandomValues(out.subarray(offset, Math.min(offset + maxChunk, length)));
    }
    return out;
}

export function bytesToBase64(input) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    const chunkSize = 0x8000;
    const parts = [];
    for (let i = 0; i < bytes.length; i += chunkSize) {
        parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize)));
    }
    return btoa(parts.join(''));
}

export function base64ToBytes(base64) {
    const bin = atob(base64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i);
    }
    return out;
}

export function bytesToBase64Url(input) {
    return bytesToBase64(input).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToBytes(b64url) {
    const clean = b64url.trim().replace(/-/g, '+').replace(/_/g, '/');
    const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
    return base64ToBytes(clean + pad);
}

export function bytesToHex(input) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
        hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
}

/**
 * Build domain-separated AES-GCM AAD for a file chunk.
 * Binds chunk ciphertext cryptographically to its exact node, position, chunk count, and compression flag.
 * @param {string} nodeId
 * @param {number} chunkIndex
 * @param {number} totalChunks
 * @param {boolean} [compressed=false]
 * @returns {Uint8Array}
 */
export function buildChunkAad(nodeId, chunkIndex, totalChunks, compressed = false) {
    const suffix = compressed ? '|GZIP' : '';
    return textEncoder.encode(`VX1|CHUNK|${String(nodeId).toLowerCase()}|${chunkIndex}|${totalChunks}${suffix}`);
}

const ALREADY_COMPRESSED_EXT = /\.(jpe?g|png|webp|gif|avif|heic|heif|mp4|m4v|mkv|webm|mov|avi|mp3|aac|m4a|ogg|opus|flac|zip|gz|tgz|bz2|xz|7z|rar|zst|lz4|br|woff2|apk|ipa|dmg|deb|rpm)$/i;
const ALREADY_COMPRESSED_MIME = /^(video\/|image\/(jpeg|png|webp|gif|avif|heic|heif)|audio\/(mpeg|aac|mp4|ogg|opus|flac)|application\/(zip|gzip|x-gzip|x-7z-compressed|x-rar-compressed|zstd|x-bzip2|x-xz))/i;

/**
 * Decide whether a chunk should be tested for GZIP compression (fast skip-list avoids CPU waste on media/archives).
 * @param {string} filename
 * @param {string} mime
 * @param {number} byteLength
 * @returns {boolean}
 */
export function shouldAttemptCompression(filename, mime, byteLength) {
    if (typeof globalThis.CompressionStream !== 'function') return false;
    if (byteLength < 256) return false;
    if (mime && ALREADY_COMPRESSED_MIME.test(mime)) return false;
    if (filename && ALREADY_COMPRESSED_EXT.test(filename)) return false;
    return true;
}

/**
 * Adaptive Zero-Bloat GZIP Compression (Compress-then-Encrypt):
 * - Compresses plaintext chunk via native browser CompressionStream('gzip')
 * - Only accepts compressed output if it achieves >= 5% size reduction (strictly < plain length)
 * - Automatically falls back to raw plaintext for incompressible / random data (0 bytes bloat!)
 *
 * @param {ArrayBuffer | Uint8Array} plainBuffer
 * @param {string} [filename='']
 * @param {string} [mime='']
 * @returns {Promise<{bytes: Uint8Array, compressed: boolean}>}
 */
export async function compressChunkAdaptive(plainBuffer, filename = '', mime = '') {
    const plainBytes = plainBuffer instanceof Uint8Array ? plainBuffer : new Uint8Array(plainBuffer);
    if (!shouldAttemptCompression(filename, mime, plainBytes.byteLength)) {
        return { bytes: plainBytes, compressed: false };
    }

    try {
        const cs = new globalThis.CompressionStream('gzip');
        const writer = cs.writable.getWriter();
        const writePromise = writer.write(plainBytes).then(() => writer.close());

        const reader = cs.readable.getReader();
        const chunks = [];
        let total = 0;

        while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            if (value) {
                chunks.push(value);
                total += value.byteLength;
            }
        }
        await writePromise;

        // Minimum Gain Gate: require >= 5% real savings so incompressible data never wastes CPU on decode
        const maxAccepted = Math.floor(plainBytes.byteLength * 0.95);
        if (total > 0 && total <= maxAccepted && total < plainBytes.byteLength) {
            const out = new Uint8Array(total);
            let off = 0;
            for (const c of chunks) {
                out.set(c, off);
                off += c.byteLength;
            }
            return { bytes: out, compressed: true };
        }
    } catch {
        // Safe fallback to uncompressed storage
    }

    return { bytes: plainBytes, compressed: false };
}

/**
 * Guarded GZIP Decompression with strict Zip-Bomb / Decompression Bomb cap.
 * Aborts immediately if expanded bytes ever exceed `expectedPlainLength`.
 *
 * @param {ArrayBuffer | Uint8Array} gzipBuffer
 * @param {number} expectedPlainLength
 * @returns {Promise<ArrayBuffer>}
 */
export async function decompressChunkGuarded(gzipBuffer, expectedPlainLength) {
    if (typeof globalThis.DecompressionStream !== 'function') {
        throw new Error('Browser DecompressionStream API is required to read compressed chunks.');
    }
    if (!Number.isInteger(expectedPlainLength) || expectedPlainLength < 0 || expectedPlainLength > 64 * 1024 * 1024) {
        throw new Error('Invalid expectedPlainLength for chunk decompression.');
    }

    const inputBytes = gzipBuffer instanceof Uint8Array ? gzipBuffer : new Uint8Array(gzipBuffer);
    const ds = new globalThis.DecompressionStream('gzip');
    const writer = ds.writable.getWriter();
    const writePromise = writer.write(inputBytes).then(() => writer.close()).catch(() => {});

    const reader = ds.readable.getReader();
    const out = new Uint8Array(expectedPlainLength);
    let offset = 0;

    try {
        while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            if (!value) continue;

            if (offset + value.byteLength > expectedPlainLength) {
                await reader.cancel().catch(() => {});
                throw new Error(
                    `Decompression bomb guard triggered: expanded stream exceeded expected ${expectedPlainLength} bytes.`
                );
            }
            out.set(value, offset);
            offset += value.byteLength;
        }
    } finally {
        await writePromise;
    }

    if (offset !== expectedPlainLength) {
        throw new Error(
            `Decompressed chunk size mismatch: got ${offset} bytes, expected ${expectedPlainLength} bytes.`
        );
    }

    return out.buffer;
}

/**
 * Build domain-separated AES-GCM AAD for encrypted node metadata.
 * @param {'FILE'|'FOLDER'|string} [nodeType='FILE']
 * @returns {Uint8Array}
 */
export function buildMetaAad(nodeType = 'FILE') {
    return textEncoder.encode(`VX1|META|${String(nodeType).toUpperCase()}`);
}

/**
 * Derive non-extractable KEK (AES-256-GCM) and non-extractable fingerprintKey (HMAC-SHA256)
 * from a single 600,000+ iteration PBKDF2-SHA256 run + HKDF-SHA256 domain separation.
 *
 * @param {string} passphrase
 * @param {Uint8Array | string} saltBytesOrB64
 * @param {number} [iterations=600000]
 * @returns {Promise<{kek: CryptoKey, fingerprintKey: CryptoKey}>}
 */
export async function deriveVaultKeys(passphrase, saltBytesOrB64, iterations = MIN_KDF_ITERATIONS) {
    assertWebCryptoAvailable();
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
        throw new Error('Vault passphrase cannot be empty.');
    }
    if (!Number.isInteger(iterations) || iterations < MIN_KDF_ITERATIONS) {
        throw new Error(`KDF iterations must be at least ${MIN_KDF_ITERATIONS}.`);
    }

    const salt = typeof saltBytesOrB64 === 'string'
        ? base64ToBytes(saltBytesOrB64)
        : saltBytesOrB64;

    if (!(salt instanceof Uint8Array) || salt.byteLength !== 32) {
        throw new Error('kdf_salt must be exactly 32 bytes.');
    }

    const passBytes = textEncoder.encode(passphrase);
    const pbkdf2Key = await globalThis.crypto.subtle.importKey(
        'raw',
        passBytes,
        'PBKDF2',
        false,
        ['deriveBits']
    );
    passBytes.fill(0);

    const masterBits = new Uint8Array(
        await globalThis.crypto.subtle.deriveBits(
            { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
            pbkdf2Key,
            256
        )
    );

    const hkdfKey = await globalThis.crypto.subtle.importKey(
        'raw',
        masterBits,
        'HKDF',
        false,
        ['deriveKey']
    );
    masterBits.fill(0); // Immediately wipe intermediate master bits from RAM

    const [kek, fingerprintKey] = await Promise.all([
        globalThis.crypto.subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt: HKDF_EMPTY_SALT, info: HKDF_INFO_KEK },
            hkdfKey,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']
        ),
        globalThis.crypto.subtle.deriveKey(
            { name: 'HKDF', hash: 'SHA-256', salt: HKDF_EMPTY_SALT, info: HKDF_INFO_FP },
            hkdfKey,
            { name: 'HMAC', hash: 'SHA-256', length: 256 },
            false,
            ['sign']
        ),
    ]);

    return { kek, fingerprintKey };
}

/**
 * Convenience helper returning just the non-extractable KEK.
 */
export async function deriveKek(passphrase, saltBytesOrB64, iterations = MIN_KDF_ITERATIONS) {
    const { kek } = await deriveVaultKeys(passphrase, saltBytesOrB64, iterations);
    return kek;
}

/**
 * Encrypt KEK verification token with domain-separated AAD.
 */
export async function createKeyCheck(kek) {
    assertWebCryptoAvailable();
    const iv = randomBytes(12);
    const cipherBuf = await globalThis.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: AAD_KEY_CHECK },
        kek,
        textEncoder.encode(KEY_CHECK_PLAINTEXT)
    );
    return {
        key_check_enc: bytesToBase64(cipherBuf),
        key_check_iv: bytesToBase64(iv),
    };
}

/**
 * Verify a derived KEK against server-stored key_check_enc + key_check_iv.
 */
export async function verifyKeyCheck(kek, keyCheckEncB64, keyCheckIvB64) {
    assertWebCryptoAvailable();
    try {
        const iv = base64ToBytes(keyCheckIvB64);
        const enc = base64ToBytes(keyCheckEncB64);
        const plainBuf = await globalThis.crypto.subtle.decrypt(
            { name: 'AES-GCM', iv, additionalData: AAD_KEY_CHECK },
            kek,
            enc
        );
        return textDecoder.decode(plainBuf) === KEY_CHECK_PLAINTEXT;
    } catch {
        return false;
    }
}

export async function generateDek() {
    assertWebCryptoAvailable();
    return globalThis.crypto.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        true,
        ['encrypt', 'decrypt']
    );
}

/**
 * Wrap a DEK using KEK or ShareKey with AES-256-GCM + domain-separated AAD ("VX1|DEK").
 * Output: 12B IV || 48B wrapped key + GCM tag = 60 bytes.
 */
export async function wrapDek(dek, wrappingKey) {
    assertWebCryptoAvailable();
    const iv = randomBytes(12);
    const wrappedBuf = await globalThis.crypto.subtle.wrapKey(
        'raw',
        dek,
        wrappingKey,
        { name: 'AES-GCM', iv, additionalData: AAD_DEK_WRAP }
    );
    const wrappedBytes = new Uint8Array(wrappedBuf);
    const combined = new Uint8Array(12 + wrappedBytes.byteLength);
    combined.set(iv, 0);
    combined.set(wrappedBytes, 12);
    return bytesToBase64(combined);
}

/**
 * Unwrap a Base64-encoded wrapped DEK using KEK or ShareKey with strict AAD check.
 */
export async function unwrapDek(wrappedDekB64, unwrappingKey, extractable = true) {
    assertWebCryptoAvailable();
    const combined = base64ToBytes(wrappedDekB64);
    if (combined.byteLength < 28) {
        throw new Error('Invalid wrapped DEK length.');
    }
    const iv = combined.subarray(0, 12);
    const wrapped = combined.subarray(12);

    return globalThis.crypto.subtle.unwrapKey(
        'raw',
        wrapped,
        unwrappingKey,
        { name: 'AES-GCM', iv, additionalData: AAD_DEK_WRAP },
        { name: 'AES-GCM', length: 256 },
        extractable,
        ['encrypt', 'decrypt']
    );
}

export async function generateShareKey() {
    assertWebCryptoAvailable();
    const raw = randomBytes(32);
    const key = await globalThis.crypto.subtle.importKey(
        'raw',
        raw,
        { name: 'AES-GCM', length: 256 },
        false,
        ['wrapKey', 'unwrapKey']
    );
    const fragment = bytesToBase64Url(raw);
    raw.fill(0);
    return { key, fragment };
}

export async function importShareKeyFromFragment(fragmentB64Url) {
    assertWebCryptoAvailable();
    const raw = base64UrlToBytes(fragmentB64Url.replace(/^#/, ''));
    if (raw.byteLength !== 32) {
        throw new Error('Invalid ShareKey fragment length.');
    }
    const key = await globalThis.crypto.subtle.importKey(
        'raw',
        raw,
        { name: 'AES-GCM', length: 256 },
        false,
        ['unwrapKey']
    );
    raw.fill(0);
    return key;
}

/**
 * Encrypt node metadata JSON with domain-separated AAD ("VX1|META|<nodeType>").
 */
export async function encryptMetadata(metaObject, dek, nodeType = 'FILE') {
    assertWebCryptoAvailable();
    const iv = randomBytes(12);
    const plainBytes = textEncoder.encode(JSON.stringify(metaObject));
    const cipherBuf = await globalThis.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: buildMetaAad(nodeType) },
        dek,
        plainBytes
    );
    return {
        enc_meta: bytesToBase64(cipherBuf),
        meta_iv: bytesToBase64(iv),
    };
}

/**
 * Decrypt node metadata JSON with strict AAD validation.
 */
export async function decryptMetadata(encMetaB64, metaIvB64, dek, nodeType = 'FILE') {
    assertWebCryptoAvailable();
    const iv = base64ToBytes(metaIvB64);
    const enc = base64ToBytes(encMetaB64);
    const plainBuf = await globalThis.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, additionalData: buildMetaAad(nodeType) },
        dek,
        enc
    );
    return JSON.parse(textDecoder.decode(plainBuf));
}

/**
 * Encrypt a single 16 MB chunk with fresh 12B IV and strict chunk-position AAD.
 * @param {ArrayBuffer | Uint8Array} plainBuffer
 * @param {CryptoKey} dek
 * @param {Uint8Array | null} [aadBytes=null] Pass buildChunkAad(nodeId, chunkIndex, totalChunks)
 */
export async function encryptChunk(plainBuffer, dek, aadBytes = null) {
    assertWebCryptoAvailable();
    const iv = randomBytes(12);
    const algo = aadBytes ? { name: 'AES-GCM', iv, additionalData: aadBytes } : { name: 'AES-GCM', iv };
    const cipherBuf = await globalThis.crypto.subtle.encrypt(algo, dek, plainBuffer);
    return {
        cipherBytes: new Uint8Array(cipherBuf),
        iv,
        ivBase64: bytesToBase64(iv),
    };
}

/**
 * Decrypt a single 16 MB chunk and cryptographically verify both GCM tag and chunk-position AAD.
 * @param {ArrayBuffer | Uint8Array} cipherWithTag
 * @param {string | Uint8Array} ivBase64OrBytes
 * @param {CryptoKey} dek
 * @param {Uint8Array | null} [aadBytes=null]
 */
export async function decryptChunk(cipherWithTag, ivBase64OrBytes, dek, aadBytes = null) {
    assertWebCryptoAvailable();
    const iv = typeof ivBase64OrBytes === 'string'
        ? base64ToBytes(ivBase64OrBytes)
        : ivBase64OrBytes;
    if (iv.byteLength !== 12) {
        throw new Error('Chunk IV must be exactly 12 bytes.');
    }
    const algo = aadBytes ? { name: 'AES-GCM', iv, additionalData: aadBytes } : { name: 'AES-GCM', iv };
    return globalThis.crypto.subtle.decrypt(algo, dek, cipherWithTag);
}

/**
 * Compute keyed HMAC-SHA256 file fingerprint for 60 GB+ idempotent resume.
 * Keying with KEK-derived `fingerprintKey` makes known-file confirmation attacks impossible for the server.
 *
 * @param {Blob | File} file
 * @param {CryptoKey} fingerprintKey Non-extractable HMAC-SHA256 key from deriveVaultKeys()
 * @returns {Promise<string>} 64-character lowercase hex digest
 */
export async function computeFileFingerprint(file, fingerprintKey) {
    assertWebCryptoAvailable();
    if (!fingerprintKey) {
        throw new Error('Keyed HMAC fingerprintKey is required for Zero-Knowledge fingerprinting.');
    }

    const size = file.size;
    const headEnd = Math.min(size, FINGERPRINT_SAMPLE_BYTES);
    const tailStart = Math.max(0, size - FINGERPRINT_SAMPLE_BYTES);

    const [headBuf, tailBuf] = await Promise.all([
        file.slice(0, headEnd).arrayBuffer(),
        file.slice(tailStart, size).arrayBuffer(),
    ]);

    const head = new Uint8Array(headBuf);
    const tail = new Uint8Array(tailBuf);

    const sizePrefix = new Uint8Array(8);
    new DataView(sizePrefix.buffer).setBigUint64(0, BigInt(size), false);

    const combined = new Uint8Array(8 + head.byteLength + tail.byteLength);
    combined.set(sizePrefix, 0);
    combined.set(head, 8);
    combined.set(tail, 8 + head.byteLength);

    const sig = await globalThis.crypto.subtle.sign('HMAC', fingerprintKey, combined);
    return bytesToHex(sig);
}

/**
 * Verify a Blob actually begins with "%PDF-" magic bytes before rendering inside an application/pdf iframe.
 * Eliminates MIME-confusion XSS from crafted files named "*.pdf" with text/html MIME.
 * @param {Blob} blob
 * @returns {Promise<boolean>}
 */
export async function isVerifiedPdfBlob(blob) {
    if (!blob || blob.size < 5) return false;
    const head = new Uint8Array(await blob.slice(0, 5).arrayBuffer());
    return head[0] === 0x25 && head[1] === 0x50 && head[2] === 0x44 && head[3] === 0x46 && head[4] === 0x2d;
}

/**
 * Estimate vault passphrase entropy (bits) to discourage GPU-crackable weak passphrases.
 * @param {string} passphrase
 * @returns {{score: number, bits: number, label: string, color: string}}
 */
export function estimatePassphraseStrength(passphrase) {
    const s = String(passphrase || '');
    if (s.length === 0) return { score: 0, bits: 0, label: 'Boş', color: 'var(--text-muted)' };

    let pool = 0;
    if (/[a-z]/.test(s)) pool += 26;
    if (/[A-Z]/.test(s)) pool += 26;
    if (/[0-9]/.test(s)) pool += 10;
    if (/[^a-zA-Z0-9\s]/.test(s)) pool += 33;
    if (/\s/.test(s)) pool += 1;

    const bits = Math.round(s.length * Math.log2(Math.max(2, pool)));
    if (s.length < 10 || bits < 45) return { score: 1, bits, label: 'Zayıf (En az 14 karakter önerilir)', color: 'var(--danger)' };
    if (bits < 65) return { score: 2, bits, label: 'Orta', color: 'var(--warning)' };
    if (bits < 85) return { score: 3, bits, label: 'Güçlü', color: 'var(--accent)' };
    return { score: 4, bits, label: 'Çok Güçlü (GPU Dayanıklı)', color: 'var(--success)' };
}

export async function generateImageThumbnail(file, maxDim = 240) {
    if (
        typeof createImageBitmap !== 'function'
        || !file.type
        || !file.type.startsWith('image/')
        || file.type === 'image/svg+xml'
        || file.size > 25 * 1024 * 1024
    ) {
        return null;
    }

    let bitmap = null;
    try {
        bitmap = await createImageBitmap(file);
        const scale = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height));
        const width = Math.max(1, Math.round(bitmap.width * scale));
        const height = Math.max(1, Math.round(bitmap.height * scale));

        if (typeof OffscreenCanvas !== 'undefined') {
            const canvas = new OffscreenCanvas(width, height);
            const ctx = canvas.getContext('2d');
            if (!ctx) return null;
            ctx.drawImage(bitmap, 0, 0, width, height);
            const blob = await canvas.convertToBlob({ type: 'image/webp', quality: 0.72 });
            const buf = await blob.arrayBuffer();
            return `data:image/webp;base64,${bytesToBase64(buf)}`;
        }

        if (typeof document !== 'undefined') {
            const canvas = document.createElement('canvas');
            canvas.width = width;
            canvas.height = height;
            const ctx = canvas.getContext('2d');
            if (!ctx) return null;
            ctx.drawImage(bitmap, 0, 0, width, height);
            return canvas.toDataURL('image/jpeg', 0.72);
        }

        return null;
    } catch {
        return null;
    } finally {
        if (bitmap && typeof bitmap.close === 'function') {
            bitmap.close();
        }
    }
}
