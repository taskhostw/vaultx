/**
 * VaultX — Hardened 60 GB+ Streaming Zero-Knowledge Decryptor & Downloader
 *
 * Integrity invariants (defends against compromised/malicious server):
 * - Verifies manifest.node_id matches requested opts.nodeId on authenticated downloads.
 * - Verifies manifest.chunks.length === manifest.total_chunks and strict index sequence 0..N-1.
 * - Binds deterministic client index `i` (NOT server-supplied ch.index) into AES-GCM AAD.
 * - Sums decrypted plaintext bytes and asserts exact match against authenticated `meta.size` before closing sink.
 * - Restricts same-origin Blob Object URLs to a strict safe preview MIME allowlist (blocks SVG/HTML XSS).
 * - Uses credit-counted backpressure (`pendingPulls`) + CSPRNG stream IDs + error ABORT in Service Worker fallback.
 */

import {
    buildChunkAad,
    bytesToHex,
    decompressChunkGuarded,
    decryptChunk,
    decryptMetadata,
    randomBytes,
    unwrapDek,
} from './crypto.js';

export const PREVIEW_BLOB_LIMIT = 256 * 1024 * 1024; // 256 MB
const DEFAULT_MAX_RETRIES = 4;

const SAFE_PREVIEW_MIMES = new Set([
    'image/png',
    'image/jpeg',
    'image/webp',
    'image/gif',
    'image/avif',
    'video/mp4',
    'video/webm',
    'video/ogg',
    'audio/mpeg',
    'audio/ogg',
    'audio/wav',
    'audio/webm',
    'audio/mp4',
    'audio/flac',
    'application/pdf',
]);

let dlSeq = 0;

export class VaultDownloader {
    constructor(options = {}) {
        this.getKek = options.getKek ?? (() => null);
        this.apiBase = (options.apiBase ?? '/api').replace(/\/+$/, '');
        this.maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
        this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
        this.onProgress = options.onProgress ?? (() => {});
        this.onComplete = options.onComplete ?? (() => {});
        this.onError = options.onError ?? (() => {});

        /** @type {Map<string, any>} */
        this._tasks = new Map();
    }

    static supportsFileSystemAccess() {
        return typeof globalThis.showSaveFilePicker === 'function';
    }

    static supportsServiceWorkerStream() {
        return (
            typeof navigator !== 'undefined'
            && 'serviceWorker' in navigator
            && Boolean(navigator.serviceWorker.controller)
            && typeof MessageChannel !== 'undefined'
        );
    }

    getTasks() {
        return Array.from(this._tasks.values(), (t) => ({ ...t.state }));
    }

    cancel(taskId) {
        const task = this._tasks.get(taskId);
        if (!task) return;
        if (['completed', 'cancelled'].includes(task.state.status)) return;

        task.cancelRequested = true;
        task.state.status = 'cancelled';
        task.state.speedBps = 0;
        task.state.etaSeconds = null;
        if (task.controller) {
            try { task.controller.abort(); } catch { /* ignore */ }
        }
        this._emitProgress(task);
    }

    clearFinished() {
        for (const [id, task] of this._tasks.entries()) {
            if (['completed', 'cancelled'].includes(task.state.status)) {
                this._tasks.delete(id);
            }
        }
    }

    /**
     * Decrypt a small/medium file (< 256 MB) into a verified Blob for in-vault preview.
     * Object URL is only minted for safe preview MIME allowlist (never text/html or image/svg+xml).
     */
    async previewFile(opts) {
        const { manifest, dek, meta, chunkUrlBuilder } = await this._loadManifestAndKeys(opts);

        if (manifest.total_size > PREVIEW_BLOB_LIMIT) {
            throw new Error(
                'File exceeds 256 MB in-browser preview limit. Use streaming download to save directly to disk.'
            );
        }

        const rawMime = typeof meta?.mime === 'string' ? meta.mime.toLowerCase().split(';')[0].trim() : '';
        const safeBlobType = SAFE_PREVIEW_MIMES.has(rawMime) ? rawMime : 'application/octet-stream';

        const parts = [];
        const expectedChunks = Number(manifest.total_chunks);
        let decryptedBytes = 0;

        for (let i = 0; i < expectedChunks; i++) {
            const ch = manifest.chunks[i];
            if (!ch || Number(ch.index) !== i) {
                throw new Error(`Integrity error: expected chunk index ${i}, server returned ${ch?.index}.`);
            }

            const cipherBuf = await this._fetchChunkWithRetry(chunkUrlBuilder(i), null);
            const isCompressed = Boolean(ch.compressed);
            const aad = buildChunkAad(manifest.node_id, i, expectedChunks, isCompressed);
            let plainBuf = await decryptChunk(cipherBuf, ch.iv, dek, aad);
            if (isCompressed) {
                plainBuf = await decompressChunkGuarded(plainBuf, Number(ch.plain_length));
            }
            decryptedBytes += plainBuf.byteLength;
            parts.push(plainBuf);

            if (typeof opts.onChunkProgress === 'function' && expectedChunks > 0) {
                opts.onChunkProgress(Math.round(((i + 1) / expectedChunks) * 100));
            }
        }

        const expectedMetaSize = Number(meta?.size);
        if (Number.isFinite(expectedMetaSize) && decryptedBytes !== expectedMetaSize) {
            throw new Error(
                `Integrity error: decrypted byte count (${decryptedBytes}) does not match authenticated file size (${expectedMetaSize}).`
            );
        }

        const blob = new Blob(parts, { type: safeBlobType });
        const url = SAFE_PREVIEW_MIMES.has(rawMime)
            && typeof URL !== 'undefined'
            && typeof URL.createObjectURL === 'function'
            ? URL.createObjectURL(blob)
            : '';

        return { blob, url, meta, size: decryptedBytes };
    }

    /**
     * Stream-download and decrypt any file (0 bytes up to 60 GB+) directly to disk with full AAD & size verification.
     */
    async downloadFile(opts) {
        const suggestedName = this._sanitizeFilename(opts.suggestedName || 'download');
        const knownSize = Number.isFinite(opts.knownSize) ? opts.knownSize : 0;

        let fileHandle = opts.fileHandle ?? null;
        if (!fileHandle && knownSize >= PREVIEW_BLOB_LIMIT && VaultDownloader.supportsFileSystemAccess()) {
            try {
                fileHandle = await globalThis.showSaveFilePicker({ suggestedName });
            } catch (err) {
                if (err?.name === 'AbortError') {
                    return {
                        id: `dl_cancelled_${++dlSeq}`,
                        kind: 'download',
                        name: suggestedName,
                        nodeId: opts.nodeId || '',
                        status: 'cancelled',
                        mode: 'fs-access',
                        totalBytes: knownSize,
                        transferredBytes: 0,
                        totalChunks: 0,
                        completedChunks: 0,
                        percent: 0,
                        speedBps: 0,
                        etaSeconds: null,
                        error: null,
                    };
                }
                throw err;
            }
        }

        const id = `dl_${Date.now()}_${++dlSeq}`;
        const task = {
            cancelRequested: false,
            controller: null,
            lastTickTime: performance.now(),
            lastTickBytes: 0,
            state: {
                id,
                kind: 'download',
                name: suggestedName,
                nodeId: opts.nodeId || '',
                status: 'queued',
                mode: fileHandle ? 'fs-access' : 'blob',
                totalBytes: knownSize,
                transferredBytes: 0,
                totalChunks: 0,
                completedChunks: 0,
                percent: 0,
                speedBps: 0,
                etaSeconds: null,
                error: null,
            },
        };

        this._tasks.set(id, task);
        this._emitProgress(task);

        try {
            const { manifest, dek, meta, chunkUrlBuilder } = await this._loadManifestAndKeys(opts);
            const finalName = this._sanitizeFilename(
                (typeof meta?.name === 'string' && meta.name) ? meta.name : suggestedName
            );
            const expectedSize = Number(meta?.size);

            task.state.name = finalName;
            task.state.totalBytes = Number.isFinite(expectedSize) ? expectedSize : manifest.total_size;
            task.state.totalChunks = manifest.total_chunks;
            task.state.status = 'downloading';
            task.lastTickTime = performance.now();
            task.lastTickBytes = 0;

            if (fileHandle) {
                task.state.mode = 'fs-access';
                this._emitProgress(task);
                await this._streamToFileSystemHandle(task, fileHandle, manifest, dek, expectedSize, chunkUrlBuilder);
            } else if (task.state.totalBytes >= PREVIEW_BLOB_LIMIT) {
                if (VaultDownloader.supportsServiceWorkerStream()) {
                    task.state.mode = 'sw-stream';
                    this._emitProgress(task);
                    await this._streamViaServiceWorker(task, finalName, manifest, dek, expectedSize, chunkUrlBuilder);
                } else {
                    throw new Error(
                        'Your browser does not support File System Access API or Service Worker streaming for files >= 256 MB. Use Chrome, Edge, or enable Service Worker.'
                    );
                }
            } else {
                task.state.mode = 'blob';
                this._emitProgress(task);
                await this._downloadViaBlob(task, finalName, manifest, dek, expectedSize, chunkUrlBuilder);
            }

            if (task.cancelRequested) {
                return { ...task.state };
            }

            task.state.status = 'completed';
            task.state.percent = 100;
            task.state.transferredBytes = task.state.totalBytes;
            task.state.completedChunks = task.state.totalChunks;
            task.state.etaSeconds = 0;
            this._emitProgress(task);
            this.onComplete({ ...task.state });
            return { ...task.state };
        } catch (err) {
            if (task.cancelRequested || err?.name === 'AbortError') {
                task.state.status = 'cancelled';
                this._emitProgress(task);
                return { ...task.state };
            }
            const errorObj = err instanceof Error ? err : new Error(String(err));
            task.state.status = 'error';
            task.state.speedBps = 0;
            task.state.etaSeconds = null;
            task.state.error = errorObj.message;
            this._emitProgress(task);
            this.onError({ ...task.state }, errorObj);
            throw errorObj;
        }
    }

    async _streamToFileSystemHandle(task, fileHandle, manifest, dek, expectedSize, chunkUrlBuilder) {
        const writable = await fileHandle.createWritable();
        let closed = false;
        let decryptedBytes = 0;
        const expectedChunks = manifest.total_chunks;

        try {
            for (let i = 0; i < expectedChunks; i++) {
                if (task.cancelRequested) {
                    await writable.abort();
                    closed = true;
                    return;
                }

                const ch = manifest.chunks[i];
                if (!ch || Number(ch.index) !== i) {
                    throw new Error(`Integrity error: expected chunk index ${i}, server returned ${ch?.index}.`);
                }

                let cipherBuf = await this._fetchChunkWithRetry(chunkUrlBuilder(i), task);
                if (task.cancelRequested) {
                    cipherBuf = null;
                    await writable.abort();
                    closed = true;
                    return;
                }

                const isCompressed = Boolean(ch.compressed);
                const aad = buildChunkAad(manifest.node_id, i, expectedChunks, isCompressed);
                let plainBuf = await decryptChunk(cipherBuf, ch.iv, dek, aad);
                cipherBuf = null;
                if (isCompressed) {
                    plainBuf = await decompressChunkGuarded(plainBuf, Number(ch.plain_length));
                }

                const plainLen = plainBuf.byteLength;
                decryptedBytes += plainLen;

                await writable.write(new Uint8Array(plainBuf));
                plainBuf = null;

                this._recordChunkProgress(task, plainLen);
            }

            if (Number.isFinite(expectedSize) && decryptedBytes !== expectedSize) {
                throw new Error(
                    `Integrity error: decrypted total (${decryptedBytes}) != authenticated file size (${expectedSize}).`
                );
            }

            await writable.close();
            closed = true;
        } catch (err) {
            if (!closed) {
                try { await writable.abort(); } catch { /* ignore */ }
            }
            throw err;
        }
    }

    /**
     * Credit-counted Service Worker streaming fallback (zero lost-wakeup deadlocks + guaranteed error ABORT).
     */
    async _streamViaServiceWorker(task, filename, manifest, dek, expectedSize, chunkUrlBuilder) {
        const controller = navigator.serviceWorker.controller;
        if (!controller) {
            throw new Error('Service Worker controller is not active.');
        }

        const streamId = `vx_${bytesToHex(randomBytes(16))}`;
        const channel = new MessageChannel();

        let pendingPulls = 0;
        let pullResolve = null;
        let streamCancelled = false;
        let finishedOrAborted = false;

        channel.port1.onmessage = (event) => {
            const msg = event.data;
            if (msg?.type === 'PULL') {
                if (pullResolve) {
                    const res = pullResolve;
                    pullResolve = null;
                    res();
                } else {
                    pendingPulls++;
                }
            } else if (msg?.type === 'CANCEL') {
                streamCancelled = true;
                task.cancelRequested = true;
                if (pullResolve) {
                    const res = pullResolve;
                    pullResolve = null;
                    res();
                }
            }
        };

        const waitForPull = () =>
            new Promise((resolve) => {
                if (streamCancelled || task.cancelRequested) {
                    resolve();
                    return;
                }
                if (pendingPulls > 0) {
                    pendingPulls--;
                    resolve();
                    return;
                }
                pullResolve = resolve;
            });

        controller.postMessage(
            {
                type: 'REGISTER_STREAM',
                streamId,
                filename,
                totalSize: Number.isFinite(expectedSize) ? expectedSize : manifest.total_size,
            },
            [channel.port2]
        );

        const iframe = document.createElement('iframe');
        iframe.style.display = 'none';
        iframe.src = `/sw-stream/${encodeURIComponent(streamId)}`;
        document.body.appendChild(iframe);

        let decryptedBytes = 0;
        const expectedChunks = manifest.total_chunks;

        try {
            for (let i = 0; i < expectedChunks; i++) {
                await waitForPull();
                if (streamCancelled || task.cancelRequested) {
                    channel.port1.postMessage({ type: 'ABORT' });
                    finishedOrAborted = true;
                    return;
                }

                const ch = manifest.chunks[i];
                if (!ch || Number(ch.index) !== i) {
                    throw new Error(`Integrity error: expected chunk index ${i}, server returned ${ch?.index}.`);
                }

                let cipherBuf = await this._fetchChunkWithRetry(chunkUrlBuilder(i), task);
                if (streamCancelled || task.cancelRequested) {
                    cipherBuf = null;
                    channel.port1.postMessage({ type: 'ABORT' });
                    finishedOrAborted = true;
                    return;
                }

                const isCompressed = Boolean(ch.compressed);
                const aad = buildChunkAad(manifest.node_id, i, expectedChunks, isCompressed);
                let plainBuf = await decryptChunk(cipherBuf, ch.iv, dek, aad);
                cipherBuf = null;
                if (isCompressed) {
                    plainBuf = await decompressChunkGuarded(plainBuf, Number(ch.plain_length));
                }

                const plainLen = plainBuf.byteLength;
                decryptedBytes += plainLen;

                channel.port1.postMessage({ type: 'CHUNK', buffer: plainBuf }, [plainBuf]);
                plainBuf = null;

                this._recordChunkProgress(task, plainLen);
            }

            if (Number.isFinite(expectedSize) && decryptedBytes !== expectedSize) {
                throw new Error(
                    `Integrity error: decrypted total (${decryptedBytes}) != authenticated file size (${expectedSize}).`
                );
            }

            channel.port1.postMessage({ type: 'END' });
            finishedOrAborted = true;
        } catch (err) {
            if (!finishedOrAborted) {
                try { channel.port1.postMessage({ type: 'ABORT' }); } catch { /* ignore */ }
                finishedOrAborted = true;
            }
            throw err;
        } finally {
            setTimeout(() => {
                if (iframe.parentNode) iframe.parentNode.removeChild(iframe);
                channel.port1.close();
            }, 5000);
        }
    }

    async _downloadViaBlob(task, filename, manifest, dek, expectedSize, chunkUrlBuilder) {
        const parts = [];
        let decryptedBytes = 0;
        const expectedChunks = manifest.total_chunks;

        for (let i = 0; i < expectedChunks; i++) {
            if (task.cancelRequested) return;

            const ch = manifest.chunks[i];
            if (!ch || Number(ch.index) !== i) {
                throw new Error(`Integrity error: expected chunk index ${i}, server returned ${ch?.index}.`);
            }

            let cipherBuf = await this._fetchChunkWithRetry(chunkUrlBuilder(i), task);
            if (task.cancelRequested) {
                cipherBuf = null;
                return;
            }

            const isCompressed = Boolean(ch.compressed);
            const aad = buildChunkAad(manifest.node_id, i, expectedChunks, isCompressed);
            let plainBuf = await decryptChunk(cipherBuf, ch.iv, dek, aad);
            cipherBuf = null;
            if (isCompressed) {
                plainBuf = await decompressChunkGuarded(plainBuf, Number(ch.plain_length));
            }
            decryptedBytes += plainBuf.byteLength;
            parts.push(plainBuf);

            this._recordChunkProgress(task, plainBuf.byteLength);
        }

        if (Number.isFinite(expectedSize) && decryptedBytes !== expectedSize) {
            throw new Error(
                `Integrity error: decrypted total (${decryptedBytes}) != authenticated file size (${expectedSize}).`
            );
        }

        // Always force application/octet-stream for downloads (never mint executable text/html/svg Blob)
        const blob = new Blob(parts, { type: 'application/octet-stream' });
        if (typeof document !== 'undefined' && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            a.style.display = 'none';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            setTimeout(() => URL.revokeObjectURL(url), 10000);
        }
    }

    async _loadManifestAndKeys(opts) {
        const unwrappingKey = opts.unwrappingKey ?? this.getKek();
        if (!unwrappingKey) {
            throw new Error('Decryption key is unavailable. Unlock vault or provide a valid share link.');
        }

        const manifestUrl = opts.manifestUrl
            ?? `${this.apiBase}/download/${encodeURIComponent(opts.nodeId)}/manifest`;
        const manifestMethod = (opts.manifestMethod || 'GET').toUpperCase();
        const baseChunkUrlBuilder = opts.chunkUrlBuilder
            ?? ((index) => `${this.apiBase}/download/${encodeURIComponent(opts.nodeId)}/chunk/${index}`);

        const resp = await this.fetchImpl(manifestUrl, {
            method: manifestMethod,
            credentials: 'same-origin',
        });
        const manifest = await resp.json().catch(() => null);
        if (!resp.ok || !manifest) {
            throw new Error(manifest?.error?.message || `Failed to fetch file manifest (HTTP ${resp.status}).`);
        }

        // Integrity check 1: verify node_id matches requested nodeId (prevents cross-file substitution)
        if (opts.nodeId && (!manifest.node_id || String(manifest.node_id).toLowerCase() !== String(opts.nodeId).toLowerCase())) {
            throw new Error('Integrity error: server manifest node_id does not match requested file.');
        }
        if (!manifest.node_id) {
            throw new Error('Integrity error: manifest is missing node_id for AAD verification.');
        }

        // Integrity check 2: verify chunk array count matches total_chunks
        const totalChunks = Number(manifest.total_chunks);
        if (!Number.isInteger(totalChunks) || totalChunks < 0 || !Array.isArray(manifest.chunks) || manifest.chunks.length !== totalChunks) {
            throw new Error(
                `Integrity error: manifest chunk count (${manifest.chunks?.length}) does not match total_chunks (${manifest.total_chunks}).`
            );
        }

        const grant = typeof manifest.download_grant === 'string' && manifest.download_grant
            ? manifest.download_grant
            : null;
        const chunkUrlBuilder = grant
            ? (index) => {
                const u = baseChunkUrlBuilder(index);
                return `${u}${u.includes('?') ? '&' : '?'}grant=${encodeURIComponent(grant)}`;
            }
            : baseChunkUrlBuilder;

        const wrappedKey = manifest.wrapped_dek ?? manifest.wrapped_dek_share;
        if (!wrappedKey) {
            throw new Error('Encrypted file key is missing (file may have been crypto-shredded).');
        }

        const dek = await unwrapDek(wrappedKey, unwrappingKey, false);
        const meta = await decryptMetadata(manifest.enc_meta, manifest.meta_iv, dek, 'FILE');

        // Integrity check 3: server-reported total_size must match authenticated encrypted meta.size
        const authSize = Number(meta?.size);
        if (Number.isFinite(authSize) && Number(manifest.total_size) !== authSize) {
            throw new Error(
                `Integrity error: manifest total_size (${manifest.total_size}) disagrees with authenticated metadata size (${authSize}).`
            );
        }

        return { manifest, dek, meta, chunkUrlBuilder };
    }

    async _fetchChunkWithRetry(url, task) {
        let lastErr = null;

        for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
            if (task?.cancelRequested) {
                const abortErr = new Error('Download cancelled.');
                abortErr.name = 'AbortError';
                throw abortErr;
            }

            const controller = new AbortController();
            if (task) task.controller = controller;

            try {
                const resp = await this.fetchImpl(url, {
                    method: 'GET',
                    credentials: 'same-origin',
                    signal: controller.signal,
                });

                if (resp.ok) {
                    return await resp.arrayBuffer();
                }

                const errData = await resp.json().catch(() => null);
                const msg = errData?.error?.message || `Chunk download failed (HTTP ${resp.status}).`;
                if (resp.status >= 400 && resp.status < 500 && resp.status !== 408 && resp.status !== 429) {
                    throw new Error(msg);
                }
                lastErr = new Error(msg);
            } catch (err) {
                if (err?.name === 'AbortError' || task?.cancelRequested) {
                    throw err;
                }
                lastErr = err instanceof Error ? err : new Error(String(err));
            } finally {
                if (task && task.controller === controller) {
                    task.controller = null;
                }
            }

            if (attempt < this.maxRetries) {
                const backoff = Math.min(10000, 600 * (2 ** attempt) + Math.floor(Math.random() * 300));
                await new Promise((r) => setTimeout(r, backoff));
            }
        }

        throw lastErr ?? new Error('Chunk download failed after retries.');
    }

    _recordChunkProgress(task, plainBytes) {
        task.state.completedChunks += 1;
        task.state.transferredBytes += plainBytes;
        task.state.percent = task.state.totalBytes === 0
            ? 100
            : Math.min(99.9, Number(((task.state.transferredBytes / task.state.totalBytes) * 100).toFixed(1)));

        const now = performance.now();
        const dtSec = Math.max(0.05, (now - task.lastTickTime) / 1000);
        const deltaBytes = Math.max(0, task.state.transferredBytes - task.lastTickBytes);
        const instantBps = deltaBytes / dtSec;

        task.state.speedBps = task.state.speedBps > 0
            ? Math.round(task.state.speedBps * 0.7 + instantBps * 0.3)
            : Math.round(instantBps);

        const remaining = Math.max(0, task.state.totalBytes - task.state.transferredBytes);
        task.state.etaSeconds = task.state.speedBps > 0
            ? Math.ceil(remaining / task.state.speedBps)
            : null;

        task.lastTickTime = now;
        task.lastTickBytes = task.state.transferredBytes;
        this._emitProgress(task);
    }

    _emitProgress(task) {
        this.onProgress({ ...task.state });
    }

    _sanitizeFilename(name) {
        return String(name).replace(/[<>:"/\\|?*\x00-\x1F]/g, '_').trim() || 'download';
    }
}
