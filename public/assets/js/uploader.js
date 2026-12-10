/**
 * VaultX — 60 GB+ Streaming Zero-Knowledge Chunked Uploader
 *
 * Design invariants:
 * - Reads files strictly via File.slice() in 16 MB chunks (< 100 MB browser RAM even for 60 GB+ files).
 * - Default concurrency = 2 to protect shared/low-core servers and HDD I/O queues.
 * - Automatic idempotent resume: matches file_fingerprint on server, unwraps original DEK, skips COMMITTED chunks.
 * - Exponential backoff with jitter on transient network/5xx errors; clean Pause, Resume, and Cancel controls.
 */

import {
    buildChunkAad,
    compressChunkAdaptive,
    computeFileFingerprint,
    encryptChunk,
    encryptMetadata,
    generateDek,
    generateImageThumbnail,
    unwrapDek,
    wrapDek,
} from './crypto.js';

export const DEFAULT_CHUNK_SIZE = 16 * 1024 * 1024; // 16 MB
export const DEFAULT_CONCURRENCY = 2;
export const DEFAULT_MAX_RETRIES = 5;

let transferSeq = 0;

/**
 * @typedef {Object} UploadTaskState
 * @property {string} id
 * @property {'upload'} kind
 * @property {string} name
 * @property {string | null} parentId
 * @property {string | null} nodeId
 * @property {'queued'|'hashing'|'uploading'|'paused'|'completing'|'completed'|'error'|'cancelled'} status
 * @property {number} totalBytes
 * @property {number} transferredBytes
 * @property {number} totalChunks
 * @property {number} completedChunks
 * @property {number} percent
 * @property {number} speedBps
 * @property {number | null} etaSeconds
 * @property {boolean} resumed
 * @property {string | null} error
 * @property {Record<string, unknown> | null} completedNode
 */

export class VaultUploader {
    /**
     * @param {Object} options
     * @param {() => CryptoKey | null} options.getKek Returns RAM-held KEK (null if vault locked)
     * @param {() => string} options.getCsrfToken Returns active session CSRF token
     * @param {string} [options.apiBase='/api']
     * @param {number} [options.chunkSize=DEFAULT_CHUNK_SIZE]
     * @param {number} [options.concurrency=DEFAULT_CONCURRENCY]
     * @param {number} [options.maxRetries=DEFAULT_MAX_RETRIES]
     * @param {typeof fetch} [options.fetchImpl=globalThis.fetch]
     * @param {(task: UploadTaskState) => void} [options.onProgress]
     * @param {(task: UploadTaskState) => void} [options.onComplete]
     * @param {(task: UploadTaskState, error: Error) => void} [options.onError]
     */
    constructor(options) {
        this.getKek = options.getKek;
        this.getFingerprintKey = options.getFingerprintKey;
        this.getCsrfToken = options.getCsrfToken;
        this.apiBase = (options.apiBase ?? '/api').replace(/\/+$/, '');
        this.chunkSize = options.chunkSize ?? DEFAULT_CHUNK_SIZE;
        this.concurrency = Math.max(1, Math.min(4, options.concurrency ?? DEFAULT_CONCURRENCY));
        this.maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
        this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
        this.onProgress = options.onProgress ?? (() => {});
        this.onComplete = options.onComplete ?? (() => {});
        this.onError = options.onError ?? (() => {});

        /** @type {Map<string, any>} */
        this._tasks = new Map();
        /** @type {string[]} */
        this._queue = [];
        this._runningFile = false;
    }

    /**
     * Enqueue a File (or Blob with name) for Zero-Knowledge encrypted chunked upload.
     * @param {File} file
     * @param {Object} [opts]
     * @param {string | null} [opts.parentId=null]
     * @param {string | null} [opts.expiresAt=null] ISO-8601 UTC string
     * @param {string[]} [opts.tags=[]]
     * @param {string} [opts.notes='']
     * @returns {UploadTaskState}
     */
    enqueue(file, opts = {}) {
        const id = `up_${Date.now()}_${++transferSeq}`;
        const totalBytes = file.size;
        const totalChunks = totalBytes === 0 ? 0 : Math.ceil(totalBytes / this.chunkSize);

        const internal = {
            file,
            expiresAt: opts.expiresAt ?? null,
            tags: Array.isArray(opts.tags) ? opts.tags : [],
            notes: typeof opts.notes === 'string' ? opts.notes : '',
            dek: null,
            committedSet: new Set(),
            inFlightControllers: new Set(),
            pauseRequested: false,
            cancelRequested: false,
            lastTickTime: 0,
            lastTickBytes: 0,
            state: {
                id,
                kind: 'upload',
                name: file.name || 'unnamed',
                parentId: opts.parentId ?? null,
                nodeId: null,
                status: 'queued',
                totalBytes,
                transferredBytes: 0,
                savedBytes: 0,
                totalChunks,
                completedChunks: 0,
                percent: 0,
                speedBps: 0,
                etaSeconds: null,
                resumed: false,
                error: null,
                completedNode: null,
            },
        };

        this._tasks.set(id, internal);
        this._queue.push(id);
        this._emitProgress(internal);
        this._pumpQueue();

        return { ...internal.state };
    }

    /**
     * Return snapshot of all tracked upload tasks.
     * @returns {UploadTaskState[]}
     */
    getTasks() {
        return Array.from(this._tasks.values(), (t) => ({ ...t.state }));
    }

    /**
     * Pause an active or queued upload (preserves server-side UPLOADING node for instant resume).
     * @param {string} taskId
     */
    pause(taskId) {
        const task = this._tasks.get(taskId);
        if (!task) return;
        if (['completed', 'cancelled', 'paused'].includes(task.state.status)) return;

        task.pauseRequested = true;
        task.state.status = 'paused';
        task.state.speedBps = 0;
        task.state.etaSeconds = null;
        this._abortInFlight(task);
        this._emitProgress(task);
    }

    /**
     * Pause all active/queued uploads (e.g., when Vault auto-locks).
     */
    pauseAll() {
        for (const id of this._tasks.keys()) {
            this.pause(id);
        }
    }

    /**
     * Resume a paused or errored upload from its exact last committed chunks.
     * @param {string} taskId
     */
    resume(taskId) {
        const task = this._tasks.get(taskId);
        if (!task) return;
        if (!['paused', 'error'].includes(task.state.status)) return;

        task.pauseRequested = false;
        task.cancelRequested = false;
        task.state.error = null;
        task.state.status = 'queued';
        if (!this._queue.includes(taskId)) {
            this._queue.push(taskId);
        }
        this._emitProgress(task);
        this._pumpQueue();
    }

    /**
     * Cancel an upload and trigger server-side Crypto-Shredding on the partial UPLOADING node.
     * @param {string} taskId
     */
    async cancel(taskId) {
        const task = this._tasks.get(taskId);
        if (!task) return;
        if (['completed', 'cancelled'].includes(task.state.status)) return;

        task.cancelRequested = true;
        task.pauseRequested = false;
        task.state.status = 'cancelled';
        task.state.speedBps = 0;
        task.state.etaSeconds = null;
        this._abortInFlight(task);
        this._queue = this._queue.filter((qid) => qid !== taskId);
        this._emitProgress(task);

        if (task.state.nodeId) {
            try {
                await this.fetchImpl(`${this.apiBase}/upload/${encodeURIComponent(task.state.nodeId)}`, {
                    method: 'DELETE',
                    credentials: 'same-origin',
                    headers: {
                        'X-CSRF-Token': this.getCsrfToken(),
                    },
                });
            } catch {
                // Best-effort server abort; Governor cleans orphaned PENDING/UPLOADING data as fallback
            }
        }
        task.dek = null;
    }

    /**
     * Remove finished/cancelled tasks from internal state.
     */
    clearFinished() {
        for (const [id, task] of this._tasks.entries()) {
            if (['completed', 'cancelled'].includes(task.state.status)) {
                this._tasks.delete(id);
            }
        }
    }

    _abortInFlight(task) {
        for (const ctrl of task.inFlightControllers) {
            try {
                ctrl.abort();
            } catch {
                // ignore
            }
        }
        task.inFlightControllers.clear();
    }

    async _pumpQueue() {
        if (this._runningFile) return;

        while (this._queue.length > 0) {
            const nextId = this._queue.shift();
            const task = this._tasks.get(nextId);
            if (!task || task.cancelRequested || task.pauseRequested || task.state.status !== 'queued') {
                continue;
            }

            this._runningFile = true;
            try {
                await this._processTask(task);
            } finally {
                this._runningFile = false;
            }
        }
    }

    async _processTask(task) {
        const kek = this.getKek();
        const fpKey = typeof this.getFingerprintKey === 'function' ? this.getFingerprintKey() : null;
        if (!kek || !fpKey) {
            task.pauseRequested = true;
            task.state.status = 'paused';
            task.state.error = 'Vault is locked. Unlock vault to resume upload.';
            this._emitProgress(task);
            return;
        }

        try {
            // 1. Keyed HMAC Fingerprint + Thumbnail + Init (or Resume)
            task.state.status = 'hashing';
            this._emitProgress(task);

            const fingerprint = await computeFileFingerprint(task.file, fpKey);
            if (task.pauseRequested || task.cancelRequested) return;

            const freshDek = task.dek ?? (await generateDek());
            const thumbB64 = await generateImageThumbnail(task.file);
            if (task.pauseRequested || task.cancelRequested) return;

            const metaObj = {
                name: task.file.name || 'unnamed',
                mime: task.file.type || 'application/octet-stream',
                size: task.file.size,
                lastModified: task.file.lastModified || Date.now(),
                thumb_b64: thumbB64,
                notes: task.notes,
                tags: task.tags,
            };

            const { enc_meta, meta_iv } = await encryptMetadata(metaObj, freshDek, 'FILE');
            const wrapped_dek = await wrapDek(freshDek, kek);

            const initPayload = {
                parent_id: task.state.parentId,
                total_size: task.state.totalBytes,
                total_chunks: task.state.totalChunks,
                file_fingerprint: fingerprint,
                enc_meta,
                meta_iv,
                wrapped_dek,
                expires_at: task.expiresAt,
            };
            if (task.state.nodeId) {
                initPayload.resume_node_id = task.state.nodeId;
            }

            const initRes = await this._apiJson('POST', '/upload/init', initPayload);
            if (task.pauseRequested || task.cancelRequested) return;

            task.state.nodeId = initRes.node_id;
            task.state.resumed = Boolean(initRes.resumed);
            if (Number.isInteger(initRes.chunk_size) && initRes.chunk_size > 0) {
                this.chunkSize = initRes.chunk_size;
            }

            // CRITICAL ZERO-KNOWLEDGE RESUME STEP:
            // If server resumed an existing UPLOADING node, unwrap ITS original DEK so remaining
            // chunks match previously committed chunks!
            if (initRes.resumed && initRes.wrapped_dek) {
                task.dek = await unwrapDek(initRes.wrapped_dek, kek, true);
            } else {
                task.dek = freshDek;
            }

            task.committedSet = new Set(Array.isArray(initRes.committed_chunks) ? initRes.committed_chunks : []);
            this._recalculateTransferredBytes(task);

            // 2. Upload remaining chunks with strict concurrency = 2 worker pool
            task.state.status = 'uploading';
            task.lastTickTime = performance.now();
            task.lastTickBytes = task.state.transferredBytes;
            this._emitProgress(task);

            const pendingIndices = [];
            for (let i = 0; i < task.state.totalChunks; i++) {
                if (!task.committedSet.has(i)) {
                    pendingIndices.push(i);
                }
            }

            let cursor = 0;
            let workerError = null;

            const runWorker = async () => {
                while (cursor < pendingIndices.length) {
                    if (task.pauseRequested || task.cancelRequested || workerError) {
                        return;
                    }
                    if (!this.getKek()) {
                        task.pauseRequested = true;
                        task.state.status = 'paused';
                        task.state.error = 'Vault locked during upload.';
                        this._emitProgress(task);
                        return;
                    }

                    const chunkIndex = pendingIndices[cursor++];
                    try {
                        await this._uploadChunkWithRetry(task, chunkIndex);
                    } catch (err) {
                        if (task.pauseRequested || task.cancelRequested || err?.name === 'AbortError') {
                            return;
                        }
                        workerError = err;
                        this._abortInFlight(task);
                        return;
                    }
                }
            };

            const workerCount = Math.min(this.concurrency, Math.max(1, pendingIndices.length));
            if (pendingIndices.length > 0) {
                await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
            }

            if (task.pauseRequested || task.cancelRequested) {
                return;
            }
            if (workerError) {
                throw workerError;
            }

            // 3. Complete upload atomically on server
            task.state.status = 'completing';
            this._emitProgress(task);

            const completeRes = await this._apiJson('POST', '/upload/complete', {
                node_id: task.state.nodeId,
            });

            task.state.status = 'completed';
            task.state.percent = 100;
            task.state.transferredBytes = task.state.totalBytes;
            task.state.completedChunks = task.state.totalChunks;
            task.state.etaSeconds = 0;
            task.state.completedNode = completeRes.node ?? null;
            task.dek = null; // Release DEK reference immediately
            this._emitProgress(task);
            this.onComplete({ ...task.state });
        } catch (err) {
            if (task.pauseRequested || task.cancelRequested || err?.name === 'AbortError') {
                return;
            }
            const errorObj = err instanceof Error ? err : new Error(String(err));
            task.state.status = 'error';
            task.state.speedBps = 0;
            task.state.etaSeconds = null;
            task.state.error = errorObj.message;
            this._emitProgress(task);
            this.onError({ ...task.state }, errorObj);
        }
    }

    async _uploadChunkWithRetry(task, chunkIndex) {
        const start = chunkIndex * this.chunkSize;
        const end = Math.min(task.state.totalBytes, start + this.chunkSize);
        const plainLength = end - start;

        let lastErr = null;
        for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
            if (task.pauseRequested || task.cancelRequested) {
                return;
            }

            // Slice ONLY this single 16 MB window from disk — never keep whole file in RAM
            let plainBuf = await task.file.slice(start, end).arrayBuffer();
            if (task.pauseRequested || task.cancelRequested) {
                plainBuf = null;
                return;
            }

            // Adaptive Compress-then-Encrypt (Zero-Bloat: compresses only if >= 5% reduction)
            let prepared = await compressChunkAdaptive(plainBuf, task.file.name || '', task.file.type || '');
            plainBuf = null; // Free raw buffer before encryption
            const isCompressed = prepared.compressed;
            const storedLength = prepared.bytes.byteLength;

            const aad = buildChunkAad(task.state.nodeId, chunkIndex, task.state.totalChunks, isCompressed);
            let encrypted = await encryptChunk(prepared.bytes, task.dek, aad);
            prepared = null; // Immediately eligible for GC before network transfer!

            const controller = new AbortController();
            task.inFlightControllers.add(controller);

            try {
                const resp = await this.fetchImpl(`${this.apiBase}/upload/chunk`, {
                    method: 'PUT',
                    credentials: 'same-origin',
                    signal: controller.signal,
                    headers: {
                        'Content-Type': 'application/octet-stream',
                        'X-CSRF-Token': this.getCsrfToken(),
                        'X-Node-Id': task.state.nodeId,
                        'X-Chunk-Index': String(chunkIndex),
                        'X-Chunk-IV': encrypted.ivBase64,
                        'X-Plain-Length': String(plainLength),
                        'X-Stored-Length': String(storedLength),
                        'X-Chunk-Compressed': isCompressed ? '1' : '0',
                    },
                    body: encrypted.cipherBytes,
                });

                encrypted = null; // Free 16 MB ciphertext buffer immediately

                if (resp.ok) {
                    task.committedSet.add(chunkIndex);
                    if (isCompressed && storedLength < plainLength) {
                        task.state.savedBytes += (plainLength - storedLength);
                    }
                    this._updateSpeedAndProgress(task);
                    return;
                }

                const errData = await this._safeJson(resp);
                const msg = errData?.error?.message || `Chunk ${chunkIndex} upload failed (HTTP ${resp.status}).`;

                // Non-retryable client/auth errors fail fast
                if (resp.status >= 400 && resp.status < 500 && resp.status !== 408 && resp.status !== 429) {
                    throw new Error(msg);
                }

                lastErr = new Error(msg);
            } catch (err) {
                encrypted = null;
                if (err?.name === 'AbortError' || task.pauseRequested || task.cancelRequested) {
                    throw err;
                }
                lastErr = err instanceof Error ? err : new Error(String(err));
            } finally {
                task.inFlightControllers.delete(controller);
            }

            if (attempt < this.maxRetries) {
                const backoffMs = Math.min(15000, 800 * (2 ** attempt) + Math.floor(Math.random() * 400));
                await this._sleepInterruptible(backoffMs, task);
            }
        }

        throw lastErr ?? new Error(`Chunk ${chunkIndex} failed after ${this.maxRetries + 1} attempts.`);
    }

    _recalculateTransferredBytes(task) {
        let bytes = 0;
        for (const idx of task.committedSet) {
            const start = idx * this.chunkSize;
            const end = Math.min(task.state.totalBytes, start + this.chunkSize);
            bytes += Math.max(0, end - start);
        }
        task.state.completedChunks = task.committedSet.size;
        task.state.transferredBytes = bytes;
        task.state.percent = task.state.totalBytes === 0
            ? 100
            : Math.min(99.9, Number(((bytes / task.state.totalBytes) * 100).toFixed(1)));
    }

    _updateSpeedAndProgress(task) {
        this._recalculateTransferredBytes(task);

        const now = performance.now();
        const dtSec = Math.max(0.05, (now - task.lastTickTime) / 1000);
        const deltaBytes = Math.max(0, task.state.transferredBytes - task.lastTickBytes);
        const instantBps = deltaBytes / dtSec;

        // Smooth speed via EWMA so ETA remains steady
        task.state.speedBps = task.state.speedBps > 0
            ? Math.round(task.state.speedBps * 0.7 + instantBps * 0.3)
            : Math.round(instantBps);

        const remainingBytes = Math.max(0, task.state.totalBytes - task.state.transferredBytes);
        task.state.etaSeconds = task.state.speedBps > 0
            ? Math.ceil(remainingBytes / task.state.speedBps)
            : null;

        task.lastTickTime = now;
        task.lastTickBytes = task.state.transferredBytes;
        this._emitProgress(task);
    }

    _emitProgress(task) {
        this.onProgress({ ...task.state });
    }

    async _apiJson(method, path, payload) {
        const resp = await this.fetchImpl(`${this.apiBase}${path}`, {
            method,
            credentials: 'same-origin',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': this.getCsrfToken(),
            },
            body: JSON.stringify(payload),
        });
        const data = await this._safeJson(resp);
        if (!resp.ok) {
            throw new Error(data?.error?.message || `API ${path} failed (HTTP ${resp.status}).`);
        }
        return data;
    }

    async _safeJson(resp) {
        try {
            return await resp.json();
        } catch {
            return null;
        }
    }

    _sleepInterruptible(ms, task) {
        return new Promise((resolve) => {
            const step = 100;
            let elapsed = 0;
            const timer = setInterval(() => {
                elapsed += step;
                if (elapsed >= ms || task.pauseRequested || task.cancelRequested) {
                    clearInterval(timer);
                    resolve();
                }
            }, step);
        });
    }
}

/**
 * Recursively traverse DataTransfer items (supports drag-and-drop of nested folders AND individual files).
 * Returns list of `{ file: File, relativePath: string }` where relativePath uses '/' separators.
 *
 * @param {DataTransfer} dataTransfer
 * @returns {Promise<Array<{file: File, relativePath: string}>>}
 */
export async function collectDroppedEntries(dataTransfer) {
    const items = Array.from(dataTransfer?.items || []);
    const entries = items
        .map((item) => (typeof item.webkitGetAsEntry === 'function' ? item.webkitGetAsEntry() : null))
        .filter(Boolean);

    if (entries.length === 0) {
        return Array.from(dataTransfer?.files || []).map((file) => ({
            file,
            relativePath: file.webkitRelativePath || file.name,
        }));
    }

    /** @type {Array<{file: File, relativePath: string}>} */
    const collected = [];

    async function walkEntry(entry, prefix) {
        if (entry.isFile) {
            const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
            collected.push({
                file,
                relativePath: prefix ? `${prefix}/${entry.name}` : entry.name,
            });
            return;
        }
        if (entry.isDirectory) {
            const dirPath = prefix ? `${prefix}/${entry.name}` : entry.name;
            const reader = entry.createReader();
            // FileSystemDirectoryReader.readEntries() returns batches (typically 100) until empty!
            while (true) {
                const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
                if (!batch || batch.length === 0) break;
                for (const child of batch) {
                    await walkEntry(child, dirPath);
                }
            }
        }
    }

    for (const entry of entries) {
        await walkEntry(entry, '');
    }

    return collected;
}

/**
 * Normalize files selected via `<input type="file" webkitdirectory multiple>` into `{ file, relativePath }`.
 *
 * @param {FileList | File[]} fileList
 * @returns {Array<{file: File, relativePath: string}>}
 */
export function collectInputFiles(fileList) {
    return Array.from(fileList || []).map((file) => ({
        file,
        relativePath: file.webkitRelativePath || file.name,
    }));
}

