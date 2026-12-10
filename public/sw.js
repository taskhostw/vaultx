/**
 * VaultX Service Worker
 * 1) Offline App Shell cache (static assets only — NEVER caches /api/* encrypted endpoints or keys)
 * 2) Streaming Decrypt Download Bridge (/sw-stream/<streamId>) for browsers without File System Access API
 */

const CACHE_NAME = 'vaultx-shell-v3';
const APP_SHELL_ASSETS = [
    '/',
    '/manifest.json',
    '/assets/img/icon.svg',
    '/assets/css/app.css',
    '/assets/js/app.js',
    '/assets/js/crypto.js',
    '/assets/js/uploader.js',
    '/assets/js/downloader.js',
    '/assets/js/ui/drive.js',
    '/assets/js/ui/icons.js',
    '/assets/js/ui/modal.js',
    '/assets/js/ui/qrcode.js',
    '/assets/js/ui/transfer.js',
];

/** @type {Map<string, {port: MessagePort, filename: string, totalSize: number, createdAt: number}>} */
const activeStreams = new Map();
const STREAM_REG_TTL_MS = 5 * 60 * 1000;

function pruneExpiredStreams() {
    const now = Date.now();
    for (const [id, entry] of activeStreams.entries()) {
        if (now - entry.createdAt > STREAM_REG_TTL_MS) {
            try { entry.port.close(); } catch { /* ignore */ }
            activeStreams.delete(id);
        }
    }
}

self.addEventListener('install', (event) => {
    event.waitUntil(
        caches.open(CACHE_NAME)
            .then((cache) => cache.addAll(APP_SHELL_ASSETS))
            .then(() => self.skipWaiting())
    );
});

self.addEventListener('activate', (event) => {
    event.waitUntil(
        caches.keys()
            .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
            .then(() => self.clients.claim())
    );
});

self.addEventListener('message', (event) => {
    const data = event.data;
    if (!data || typeof data !== 'object') return;

    if (data.type === 'REGISTER_STREAM' && data.streamId && event.ports && event.ports[0]) {
        pruneExpiredStreams();
        activeStreams.set(String(data.streamId), {
            port: event.ports[0],
            filename: String(data.filename || 'download'),
            totalSize: Number(data.totalSize) || 0,
            createdAt: Date.now(),
        });
    }
});

self.addEventListener('fetch', (event) => {
    const url = new URL(event.request.url);

    // 1. Virtual streaming download endpoint for 60 GB+ fallback decryption
    if (url.origin === self.location.origin && url.pathname.startsWith('/sw-stream/')) {
        const streamId = decodeURIComponent(url.pathname.slice('/sw-stream/'.length));
        const entry = activeStreams.get(streamId);
        if (!entry) {
            event.respondWith(new Response('Stream expired or not found.', { status: 404 }));
            return;
        }
        activeStreams.delete(streamId);
        event.respondWith(createStreamResponse(entry));
        return;
    }

    // 2. Never cache API requests or non-GET requests
    if (event.request.method !== 'GET' || url.pathname.startsWith('/api/')) {
        return;
    }

    // 3. Network-first for HTML navigations (ensures fresh SPA shell + /s/<share> routing)
    if (event.request.mode === 'navigate') {
        event.respondWith(
            fetch(event.request)
                .catch(() => caches.match('/'))
        );
        return;
    }

    // 4. Stale-while-revalidate for static assets under /assets/
    if (url.origin === self.location.origin && (url.pathname.startsWith('/assets/') || url.pathname === '/manifest.json')) {
        event.respondWith(
            caches.match(event.request).then((cached) => {
                const networkFetch = fetch(event.request)
                    .then((resp) => {
                        if (resp && resp.ok) {
                            const clone = resp.clone();
                            caches.open(CACHE_NAME).then((c) => c.put(event.request, clone));
                        }
                        return resp;
                    })
                    .catch(() => cached);

                return cached || networkFetch;
            })
        );
    }
});

function createStreamResponse(entry) {
    const { port, filename, totalSize } = entry;
    const safeName = filename.replace(/["\\\r\n]/g, '_');
    const encodedName = encodeURIComponent(filename);

    const stream = new ReadableStream({
        start(controller) {
            port.onmessage = (ev) => {
                const msg = ev.data;
                if (!msg) return;
                if (msg.type === 'CHUNK' && msg.buffer) {
                    controller.enqueue(new Uint8Array(msg.buffer));
                } else if (msg.type === 'END') {
                    controller.close();
                    port.close();
                } else if (msg.type === 'ABORT') {
                    controller.error(new Error('Stream aborted by client.'));
                    port.close();
                }
            };
        },
        pull() {
            port.postMessage({ type: 'PULL' });
        },
        cancel() {
            try {
                port.postMessage({ type: 'CANCEL' });
                port.close();
            } catch {
                // ignore
            }
        },
    });

    const headers = new Headers({
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': `attachment; filename="${safeName}"; filename*=UTF-8''${encodedName}`,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
    });
    if (totalSize > 0) {
        headers.set('Content-Length', String(totalSize));
    }

    return new Response(stream, { status: 200, headers });
}
