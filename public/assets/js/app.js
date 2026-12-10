/**
 * VaultX — Master Pro File Manager SPA Controller
 *
 * Security invariants:
 * - `kek` (AES-256-GCM) and `fingerprintKey` (HMAC-SHA256) live strictly inside this module closure in RAM.
 * - Both keys & decrypted metadata caches are wiped immediately on auto-lock (15 min) or logout.
 * - All AES-GCM metadata/chunk operations enforce strict Associated Data (AAD).
 */

import {
    MIN_KDF_ITERATIONS,
    bytesToBase64,
    createKeyCheck,
    decryptMetadata,
    deriveVaultKeys,
    encryptMetadata,
    estimatePassphraseStrength,
    generateDek,
    generateShareKey,
    importShareKeyFromFragment,
    isVerifiedPdfBlob,
    randomBytes,
    unwrapDek,
    verifyKeyCheck,
    wrapDek,
} from './crypto.js';
import { PREVIEW_BLOB_LIMIT, VaultDownloader } from './downloader.js';
import { VaultUploader, collectInputFiles } from './uploader.js';
import { DriveView, fileIconHtmlFor } from './ui/drive.js';
import { icon } from './ui/icons.js';
import { ModalManager, showToast } from './ui/modal.js';
import { TransferDrawer, escapeHtml, formatBytes } from './ui/transfer.js';

const AUTO_LOCK_MS = 15 * 60 * 1000; // 15 minutes inactivity auto-lock
const API_BASE = '/api';

// --- Strictly RAM-Only Sensitive Closure State ---
/** @type {CryptoKey | null} */
let kek = null;
/** @type {CryptoKey | null} */
let fingerprintKey = null;
/** @type {Map<string, any>} */
const decryptedIndex = new Map();
/** @type {Map<string, CryptoKey>} */
const dekCache = new Map();

// --- Application Session & UI State ---
const state = {
    csrfToken: '',
    authenticated: false,
    requires2fa: false,
    allowRegistration: false,
    user: null,
    view: 'drive', // 'drive' | 'shared' | 'expiring' | 'trash' | 'stats'
    viewMode: localStorage.getItem('vaultx_view_mode') === 'list' ? 'list' : 'grid',
    theme: localStorage.getItem('vaultx_theme') === 'light' ? 'light' : 'dark',
    sortBy: 'date_desc',
    typeFilter: 'all',
    inspectorOpen: false,
    inspectedNodeId: null,
    currentParentId: null,
    breadcrumbs: [],
    visibleNodes: [],
    searchQuery: '',
    lastActivityMs: Date.now(),
    stats: null,
};

const modal = new ModalManager();
let transferDrawer = null;
let uploader = null;
let downloader = null;
let driveView = null;
let lockTimerId = null;

// --- API Helper ---
async function apiRequest(method, path, body = null) {
    const headers = {};
    if (state.csrfToken && method !== 'GET') {
        headers['X-CSRF-Token'] = state.csrfToken;
    }
    let payload = undefined;
    if (body !== null) {
        headers['Content-Type'] = 'application/json';
        payload = JSON.stringify(body);
    }

    const resp = await fetch(`${API_BASE}${path}`, {
        method,
        credentials: 'same-origin',
        headers,
        body: payload,
    });

    const data = await resp.json().catch(() => null);
    if (!resp.ok) {
        const msg = data?.error?.message || `İstek başarısız (HTTP ${resp.status}).`;
        const err = new Error(msg);
        err.status = resp.status;
        err.code = data?.error?.code || 'API_ERROR';
        if (resp.status === 401 && err.code === 'UNAUTHENTICATED') {
            handleSessionExpired();
        }
        throw err;
    }
    if (data?.csrf_token) {
        state.csrfToken = data.csrf_token;
    }
    return data;
}

// --- Theme, View Mode & Inspector ---
function applyTheme(theme) {
    state.theme = theme === 'light' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', state.theme);
    localStorage.setItem('vaultx_theme', state.theme);
    const btn = document.getElementById('btn-theme-toggle');
    if (btn) btn.innerHTML = icon(state.theme === 'dark' ? 'sun' : 'moon', 17);
}

function applyViewMode(mode) {
    state.viewMode = mode === 'list' ? 'list' : 'grid';
    localStorage.setItem('vaultx_view_mode', state.viewMode);
    document.getElementById('btn-view-grid')?.classList.toggle('active', state.viewMode === 'grid');
    document.getElementById('btn-view-list')?.classList.toggle('active', state.viewMode === 'list');
    if (state.view !== 'stats') {
        renderCurrentView();
    }
}

function toggleInspector(forceState = null) {
    state.inspectorOpen = forceState !== null ? Boolean(forceState) : !state.inspectorOpen;
    const panel = document.getElementById('inspector-panel');
    panel?.classList.toggle('hidden', !state.inspectorOpen);
    if (state.inspectorOpen) {
        const node = state.inspectedNodeId
            ? (state.visibleNodes.find((n) => n.id === state.inspectedNodeId) || decryptedIndex.get(state.inspectedNodeId) || null)
            : null;
        driveView?.renderInspector(node);
    }
}

function syncTotpIndicator() {
    const dot = document.getElementById('totp-status-dot');
    if (!dot) return;
    const enabled = Boolean(state.user?.totp_enabled);
    dot.classList.toggle('on', enabled);
    dot.classList.toggle('off', !enabled);
    dot.title = enabled ? 'Authy 2FA Aktif' : '2FA Kapalı — Etkinleştirmeniz önerilir';
}

// --- Zero-Knowledge Node Decryption ---
async function decryptNodeRow(rawNode) {
    if (!kek) throw new Error('Kasa kilitli.');
    let dek = dekCache.get(rawNode.id);
    if (!dek) {
        if (!rawNode.wrapped_dek) {
            throw new Error('Düğüm anahtarı eksik.');
        }
        dek = await unwrapDek(rawNode.wrapped_dek, kek, true);
        dekCache.set(rawNode.id, dek);
    }

    const nodeType = rawNode.node_type || 'FOLDER';
    let meta;
    try {
        meta = await decryptMetadata(rawNode.enc_meta, rawNode.meta_iv, dek, nodeType);
    } catch {
        meta = { name: '(Çözülemedi)', mime: 'application/octet-stream', size: rawNode.total_size };
    }

    const rawThumb = typeof meta?.thumb_b64 === 'string' ? meta.thumb_b64 : null;
    const safeThumb = rawThumb && /^data:image\/(webp|jpeg|png);base64,[A-Za-z0-9+/=]+$/.test(rawThumb)
        ? rawThumb
        : null;

    return {
        ...rawNode,
        meta: {
            name: String(meta?.name || 'İsimsiz'),
            mime: String(meta?.mime || 'application/octet-stream'),
            size: Number(meta?.size ?? rawNode.total_size ?? 0),
            thumb_b64: safeThumb,
            notes: typeof meta?.notes === 'string' ? meta.notes : '',
            tags: Array.isArray(meta?.tags) ? meta.tags : [],
        },
    };
}

async function decryptNodeBatch(rawNodes) {
    const out = [];
    const batchSize = 12;
    for (let i = 0; i < rawNodes.length; i += batchSize) {
        const slice = rawNodes.slice(i, i + batchSize);
        const settled = await Promise.allSettled(slice.map((n) => decryptNodeRow(n)));
        for (const r of settled) {
            if (r.status === 'fulfilled') out.push(r.value);
        }
    }
    return out;
}

// --- Security Lock & Auto-Lock ---
function touchActivity() {
    state.lastActivityMs = Date.now();
}

function lockVault(reasonMessage = null) {
    if (uploader) uploader.pauseAll();
    kek = null;
    fingerprintKey = null;
    decryptedIndex.clear();
    dekCache.clear();
    state.visibleNodes = [];
    state.breadcrumbs = [];
    state.inspectedNodeId = null;
    modal.close();
    closeCommandPalette();
    driveView?.hideContextMenu();

    const driveContainer = document.getElementById('drive-container');
    if (driveContainer) driveContainer.innerHTML = '';

    document.getElementById('app-shell')?.classList.add('hidden');
    showAuthGate(reasonMessage);
}

function handleSessionExpired() {
    state.authenticated = false;
    state.requires2fa = false;
    state.user = null;
    lockVault('Oturum süresi doldu. Lütfen tekrar giriş yapın.');
}

function startAutoLockWatcher() {
    if (lockTimerId) clearInterval(lockTimerId);

    const events = ['pointerdown', 'keydown', 'touchstart', 'wheel'];
    events.forEach((ev) => window.addEventListener(ev, touchActivity, { passive: true }));

    lockTimerId = setInterval(() => {
        if (!kek || !state.authenticated) return;
        const elapsed = Date.now() - state.lastActivityMs;
        const remaining = AUTO_LOCK_MS - elapsed;

        const label = document.getElementById('lock-countdown');
        if (remaining <= 0) {
            lockVault('15 dakikalık hareketsizlik nedeniyle RAM üzerindeki KEK temizlendi ve kasa kilitlendi.');
            return;
        }
        if (label) {
            const totalSec = Math.ceil(remaining / 1000);
            const m = String(Math.floor(totalSec / 60)).padStart(2, '0');
            const s = String(totalSec % 60).padStart(2, '0');
            label.textContent = `Otomatik kilit: ${m}:${s}`;
        }
    }, 1000);
}

// --- Auth / Authy 2FA / Vault Init / Unlock Gate ---
function showAuthGate(bannerMessage = null) {
    const gate = document.getElementById('auth-gate');
    const title = document.getElementById('auth-title');
    const sub = document.getElementById('auth-subtitle');
    const body = document.getElementById('auth-body');
    if (!gate || !body) return;

    gate.classList.remove('hidden');

    if (!state.authenticated && state.requires2fa) {
        title.textContent = 'Authy / 2FA Doğrulaması';
        sub.textContent = 'İki aşamalı güvenlik doğrulaması gerekli';
        render2faLoginForm(body, bannerMessage);
        return;
    }

    if (!state.authenticated) {
        title.textContent = 'VaultX Giriş';
        sub.textContent = 'Zero-Knowledge Kişisel Bulut Kasası';
        renderLoginOrRegisterForm(body, 'login', bannerMessage);
        return;
    }

    if (!state.user?.vault_initialized) {
        title.textContent = 'Kasa Anahtarını Oluştur';
        sub.textContent = 'İlk kurulum — %100 Tarayıcı İçi Zero-Knowledge';
        renderVaultInitForm(body, bannerMessage);
        return;
    }

    title.textContent = 'Kasa Kilitli';
    sub.textContent = `${state.user.username} — Master Key yalnızca RAM'de türetilir`;
    renderVaultUnlockForm(body, bannerMessage);
}

function render2faLoginForm(container, bannerMessage) {
    container.innerHTML = `
        ${bannerMessage ? `<div class="info-banner">${escapeHtml(bannerMessage)}</div>` : ''}
        <div class="info-banner">
            <strong>Authy</strong> veya Authenticator uygulamanızdaki 6 haneli tek kullanımlık kodu girin (veya tek kullanımlık kurtarma kodunuzu kullanın).
        </div>
        <form id="twofa-verify-form">
            <div class="form-group">
                <label class="form-label" for="twofa-code">6 Haneli Authy Kodu / Kurtarma Kodu</label>
                <input id="twofa-code" class="form-input" type="text" required autocomplete="one-time-code" inputmode="numeric" placeholder="123456 veya XXXX-XXXX-XXXX" maxlength="32">
            </div>
            <div id="twofa-err" class="form-error hidden"></div>
            <button type="submit" class="btn btn-primary btn-block" id="twofa-submit">${icon('shieldCheck', 15)}<span>Kodu Doğrula</span></button>
        </form>
        <div class="auth-footer-row">
            <span>İki aşamalı doğrulama</span>
            <button type="button" class="btn btn-ghost btn-sm" id="twofa-back">Geri Dön</button>
        </div>
    `;

    const input = container.querySelector('#twofa-code');
    const form = container.querySelector('#twofa-verify-form');
    const errEl = container.querySelector('#twofa-err');
    const btn = container.querySelector('#twofa-submit');

    input?.focus();
    container.querySelector('#twofa-back')?.addEventListener('click', () => {
        state.requires2fa = false;
        showAuthGate();
    });

    // Auto-submit smoothly when user enters exact 6 digits
    input?.addEventListener('input', () => {
        const clean = input.value.replace(/\s+/g, '');
        if (/^\d{6}$/.test(clean) && !btn.disabled) {
            form?.requestSubmit();
        }
    });

    form?.addEventListener('submit', async (e) => {
        e.preventDefault();
        errEl.classList.add('hidden');
        btn.disabled = true;
        try {
            const res = await apiRequest('POST', '/auth/2fa/verify', { code: input.value.trim() });
            state.authenticated = true;
            state.requires2fa = false;
            state.user = res.user;
            showAuthGate();
        } catch (err) {
            errEl.textContent = err?.message || 'Kod doğrulanamadı.';
            errEl.classList.remove('hidden');
            btn.disabled = false;
            input.select();
        }
    });
}

function renderLoginOrRegisterForm(container, mode, bannerMessage) {
    const showTabs = state.allowRegistration;
    container.innerHTML = `
        ${bannerMessage ? `<div class="info-banner">${escapeHtml(bannerMessage)}</div>` : ''}
        ${showTabs ? `
            <div class="auth-tabs">
                <button type="button" class="auth-tab ${mode === 'login' ? 'active' : ''}" data-auth-tab="login">Giriş Yap</button>
                <button type="button" class="auth-tab ${mode === 'register' ? 'active' : ''}" data-auth-tab="register">Yeni Hesap</button>
            </div>
        ` : ''}
        <form id="auth-form">
            <div class="form-group">
                <label class="form-label" for="auth-username">Kullanıcı Adı</label>
                <input id="auth-username" class="form-input" type="text" required autocomplete="username" minlength="3" maxlength="64">
            </div>
            <div class="form-group">
                <label class="form-label" for="auth-password">Hesap Giriş Parolası</label>
                <input id="auth-password" class="form-input" type="password" required autocomplete="${mode === 'login' ? 'current-password' : 'new-password'}" minlength="${mode === 'login' ? 1 : 10}">
            </div>
            ${mode === 'register' ? `
                <div class="form-group">
                    <label class="form-label" for="auth-vault-pass">Kasa Şifreleme Parolası (Zero-Knowledge KEK)</label>
                    <input id="auth-vault-pass" class="form-input" type="password" required autocomplete="new-password" minlength="10">
                    <div class="strength-track"><div class="strength-fill" id="reg-strength-fill" style="width:0%"></div></div>
                    <div class="form-hint" id="reg-strength-label">Sunucuya asla gönderilmez. En az 14 karakterli güçlü parola önerilir.</div>
                </div>
            ` : ''}
            <div id="auth-error" class="form-error hidden"></div>
            <button type="submit" class="btn btn-primary btn-block" id="auth-submit">
                ${mode === 'login' ? 'Giriş Yap' : 'Hesabı & Kasayı Oluştur'}
            </button>
        </form>
    `;

    container.querySelectorAll('[data-auth-tab]').forEach((tab) => {
        tab.addEventListener('click', () => renderLoginOrRegisterForm(container, tab.dataset.authTab, null));
    });

    const regVaultPass = container.querySelector('#auth-vault-pass');
    regVaultPass?.addEventListener('input', () => {
        const st = estimatePassphraseStrength(regVaultPass.value);
        const fill = container.querySelector('#reg-strength-fill');
        const lbl = container.querySelector('#reg-strength-label');
        if (fill) {
            fill.style.width = `${st.score * 25}%`;
            fill.style.background = st.color;
        }
        if (lbl) lbl.textContent = `${st.label} (~${st.bits} bit entropi)`;
    });

    container.querySelector('#auth-username')?.focus();

    container.querySelector('#auth-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const errEl = container.querySelector('#auth-error');
        const btn = container.querySelector('#auth-submit');
        errEl.classList.add('hidden');
        btn.disabled = true;

        const username = container.querySelector('#auth-username').value.trim();
        const password = container.querySelector('#auth-password').value;

        try {
            if (mode === 'register') {
                const vaultPass = regVaultPass.value;
                btn.textContent = 'PBKDF2 (600.000 tur) + HKDF anahtarlar türetiliyor...';
                const salt = randomBytes(32);
                const keys = await deriveVaultKeys(vaultPass, salt, MIN_KDF_ITERATIONS);
                const keyCheck = await createKeyCheck(keys.kek);

                const res = await apiRequest('POST', '/auth/register', {
                    username,
                    password,
                    kdf_salt: bytesToBase64(salt),
                    kdf_iterations: MIN_KDF_ITERATIONS,
                    key_check_enc: keyCheck.key_check_enc,
                    key_check_iv: keyCheck.key_check_iv,
                });

                state.authenticated = true;
                state.user = res.user;
                kek = keys.kek;
                fingerprintKey = keys.fingerprintKey;
                touchActivity();
                await enterUnlockedVault();
            } else {
                const res = await apiRequest('POST', '/auth/login', { username, password });
                if (res.requires_2fa) {
                    state.authenticated = false;
                    state.requires2fa = true;
                    showAuthGate();
                    return;
                }
                state.authenticated = true;
                state.requires2fa = false;
                state.user = res.user;
                showAuthGate();
            }
        } catch (err) {
            errEl.textContent = err?.message || 'Giriş başarısız.';
            errEl.classList.remove('hidden');
            btn.disabled = false;
            btn.textContent = mode === 'login' ? 'Giriş Yap' : 'Hesabı & Kasayı Oluştur';
        }
    });
}

function renderVaultInitForm(container, bannerMessage) {
    container.innerHTML = `
        ${bannerMessage ? `<div class="info-banner">${escapeHtml(bannerMessage)}</div>` : ''}
        <div class="info-banner">
            Şimdi yalnızca tarayıcınızda çalışacak <strong>Zero-Knowledge Kasa Parolanızı</strong> belirleyin. Çevrimdışı GPU saldırılarına karşı en az <strong>14+ karakter</strong> (veya 5 kelimelik parola cümlesi) kullanın.
        </div>
        <form id="vault-init-form">
            <div class="form-group">
                <label class="form-label" for="init-pass">Yeni Kasa Parolası</label>
                <input id="init-pass" class="form-input" type="password" required minlength="10" autocomplete="new-password">
                <div class="strength-track"><div class="strength-fill" id="init-strength-fill" style="width:0%"></div></div>
                <div class="form-hint" id="init-strength-label">Entropi ölçümü bekleniyor...</div>
            </div>
            <div class="form-group">
                <label class="form-label" for="init-pass-confirm">Kasa Parolası (Tekrar)</label>
                <input id="init-pass-confirm" class="form-input" type="password" required minlength="10" autocomplete="new-password">
            </div>
            <div id="vault-init-err" class="form-error hidden"></div>
            <button type="submit" class="btn btn-primary btn-block" id="vault-init-btn">${icon('lock', 15)}<span>Kasayı Şifrele ve Başlat</span></button>
        </form>
        <div class="auth-footer-row">
            <span>Hesap: <strong>${escapeHtml(state.user.username)}</strong></span>
            <button type="button" class="btn btn-ghost btn-sm" id="gate-logout">Çıkış Yap</button>
        </div>
    `;

    const p1El = container.querySelector('#init-pass');
    p1El?.focus();
    p1El?.addEventListener('input', () => {
        const st = estimatePassphraseStrength(p1El.value);
        const fill = container.querySelector('#init-strength-fill');
        const lbl = container.querySelector('#init-strength-label');
        if (fill) {
            fill.style.width = `${st.score * 25}%`;
            fill.style.background = st.color;
        }
        if (lbl) lbl.textContent = `${st.label} (~${st.bits} bit entropi)`;
    });

    container.querySelector('#gate-logout')?.addEventListener('click', () => performLogout());

    container.querySelector('#vault-init-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const errEl = container.querySelector('#vault-init-err');
        const btn = container.querySelector('#vault-init-btn');
        const p1 = p1El.value;
        const p2 = container.querySelector('#init-pass-confirm').value;

        errEl.classList.add('hidden');
        if (p1 !== p2) {
            errEl.textContent = 'Kasa parolaları eşleşmiyor.';
            errEl.classList.remove('hidden');
            return;
        }

        btn.disabled = true;
        btn.textContent = 'PBKDF2-SHA256 (600.000 tur) + HKDF anahtarlar türetiliyor...';

        try {
            const iterations = Math.max(MIN_KDF_ITERATIONS, Number(state.user.kdf_iterations) || MIN_KDF_ITERATIONS);
            const keys = await deriveVaultKeys(p1, state.user.kdf_salt, iterations);
            const keyCheck = await createKeyCheck(keys.kek);

            const res = await apiRequest('POST', '/auth/vault-init', {
                key_check_enc: keyCheck.key_check_enc,
                key_check_iv: keyCheck.key_check_iv,
            });

            state.user = res.user;
            kek = keys.kek;
            fingerprintKey = keys.fingerprintKey;
            touchActivity();
            showToast('Zero-Knowledge kasanız başarıyla başlatıldı.', 'success');
            await enterUnlockedVault();
        } catch (err) {
            errEl.textContent = err?.message || 'Kasa başlatılamadı.';
            errEl.classList.remove('hidden');
            btn.disabled = false;
            btn.innerHTML = `${icon('lock', 15)}<span>Kasayı Şifrele ve Başlat</span>`;
        }
    });
}

function renderVaultUnlockForm(container, bannerMessage) {
    container.innerHTML = `
        ${bannerMessage ? `<div class="info-banner">${escapeHtml(bannerMessage)}</div>` : ''}
        <form id="vault-unlock-form">
            <div class="form-group">
                <label class="form-label" for="unlock-pass">Kasa Parolası</label>
                <input id="unlock-pass" class="form-input" type="password" required autocomplete="current-password" placeholder="Zero-Knowledge kasa parolanız...">
                <div class="form-hint">Doğrulama tarayıcınızda PBKDF2-SHA256 (${Number(state.user.kdf_iterations).toLocaleString('tr-TR')} tur) + HKDF ile yapılır.</div>
            </div>
            <div id="unlock-err" class="form-error hidden"></div>
            <button type="submit" class="btn btn-primary btn-block" id="unlock-btn">${icon('unlock', 15)}<span>Kasayı Aç</span></button>
        </form>
        <div class="auth-footer-row">
            <span>Hesap: <strong>${escapeHtml(state.user.username)}</strong></span>
            <button type="button" class="btn btn-ghost btn-sm" id="gate-logout">Farklı Hesap / Çıkış</button>
        </div>
    `;

    container.querySelector('#unlock-pass')?.focus();
    container.querySelector('#gate-logout')?.addEventListener('click', () => performLogout());

    container.querySelector('#vault-unlock-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const errEl = container.querySelector('#unlock-err');
        const btn = container.querySelector('#unlock-btn');
        const pass = container.querySelector('#unlock-pass').value;

        errEl.classList.add('hidden');
        btn.disabled = true;
        btn.textContent = 'Anahtar türetiliyor & doğrulanıyor...';

        try {
            const keys = await deriveVaultKeys(pass, state.user.kdf_salt, Number(state.user.kdf_iterations));
            const valid = await verifyKeyCheck(keys.kek, state.user.key_check_enc, state.user.key_check_iv);
            if (!valid) {
                errEl.textContent = 'Kasa parolası hatalı. KEK doğrulama belirteci çözülemedi.';
                errEl.classList.remove('hidden');
                btn.disabled = false;
                btn.innerHTML = `${icon('unlock', 15)}<span>Kasayı Aç</span>`;
                return;
            }

            kek = keys.kek;
            fingerprintKey = keys.fingerprintKey;
            touchActivity();
            await enterUnlockedVault();
        } catch (err) {
            errEl.textContent = err?.message || 'Kasa açılamadı.';
            errEl.classList.remove('hidden');
            btn.disabled = false;
            btn.innerHTML = `${icon('unlock', 15)}<span>Kasayı Aç</span>`;
        }
    });
}

async function performLogout() {
    try {
        await apiRequest('POST', '/auth/logout', {});
    } catch {
        // ignore
    }
    state.authenticated = false;
    state.requires2fa = false;
    state.user = null;
    lockVault('Güvenli çıkış yapıldı. RAM üzerindeki tüm şifreleme anahtarları temizlendi.');
}

// --- Unlocked Vault Lifecycle ---
async function enterUnlockedVault() {
    document.getElementById('auth-gate')?.classList.add('hidden');
    document.getElementById('app-shell')?.classList.remove('hidden');

    const uname = state.user?.username || 'Kullanıcı';
    const nameEl = document.getElementById('user-name');
    const avatarEl = document.getElementById('user-avatar');
    if (nameEl) nameEl.textContent = uname;
    if (avatarEl) avatarEl.textContent = uname.charAt(0).toUpperCase();
    syncTotpIndicator();

    await Promise.all([
        refreshFullSearchIndex(),
        refreshStats(),
    ]);
    await loadView(state.view, state.currentParentId);
}

async function refreshFullSearchIndex() {
    if (!kek) return;
    try {
        decryptedIndex.clear();
        const pageSize = 250;
        for (let offset = 0; offset < 5000; offset += pageSize) {
            const res = await apiRequest('GET', `/nodes?view=all&limit=${pageSize}&offset=${offset}`);
            const batch = res.nodes || [];
            if (batch.length === 0) break;
            const decoded = await decryptNodeBatch(batch);
            for (const n of decoded) {
                decryptedIndex.set(n.id, n);
            }
            if (batch.length < pageSize) break;
        }
    } catch (err) {
        console.warn('Search index sync failed:', err);
    }
}

async function refreshStats() {
    if (!state.authenticated) return;
    try {
        const stats = await apiRequest('GET', '/stats');
        state.stats = stats;

        const usedEl = document.getElementById('stat-used-bytes');
        const savingsEl = document.getElementById('stat-inode-savings');
        const compressEl = document.getElementById('stat-compress-savings');
        const slabsEl = document.getElementById('stat-slab-summary');
        const liveBar = document.getElementById('stat-live-bar');
        const badgeTrash = document.getElementById('badge-trash');
        const badgeExp = document.getElementById('badge-expiring');

        if (usedEl) usedEl.textContent = formatBytes(stats.user?.stored_bytes || stats.user?.active_bytes || 0);
        if (savingsEl) savingsEl.textContent = `%${Number(stats.storage?.inode_savings_pct || 0).toFixed(0)}`;
        if (compressEl) compressEl.textContent = `%${Number(stats.user?.compression_savings_pct || 0).toFixed(0)}`;
        if (slabsEl) slabsEl.textContent = `${stats.storage?.total_slabs || 0} slab`;

        if (liveBar) {
            const totalPack = (stats.storage?.live_bytes || 0) + (stats.storage?.dead_bytes || 0);
            const pct = totalPack > 0 ? Math.min(100, Math.round((stats.storage.live_bytes / totalPack) * 100)) : 0;
            liveBar.style.width = `${pct}%`;
        }

        const trashCount = Number(stats.user?.trash_files || 0);
        if (badgeTrash) {
            badgeTrash.textContent = String(trashCount);
            badgeTrash.classList.toggle('hidden', trashCount === 0);
        }

        const expCount = Number(stats.user?.expiring_nodes || 0);
        if (badgeExp) {
            badgeExp.textContent = String(expCount);
            badgeExp.classList.toggle('hidden', expCount === 0);
        }
    } catch {
        // Non-fatal
    }
}

async function loadView(view, parentId = null) {
    if (!kek) return;
    state.view = view;
    if (view === 'drive') {
        state.currentParentId = parentId;
    }

    document.querySelectorAll('.nav-item[data-nav]').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.nav === view);
    });
    document.getElementById('type-filter-pills')?.classList.toggle('hidden', view === 'stats');

    closeMobileSidebar();

    if (view === 'stats') {
        await refreshStats();
        driveView.renderBreadcrumbs({ view: 'stats', breadcrumbs: [], searchQuery: '' });
        driveView.renderStatsView(state.stats || {});
        return;
    }

    if (view === 'shared') {
        await refreshFullSearchIndex();
        state.breadcrumbs = [];
        state.visibleNodes = Array.from(decryptedIndex.values()).filter((n) => (n.share_count || 0) > 0);
        renderCurrentView();
        return;
    }

    try {
        const params = new URLSearchParams({ view });
        if (view === 'drive' && state.currentParentId) {
            params.set('parent_id', state.currentParentId);
        }
        const res = await apiRequest('GET', `/nodes?${params.toString()}`);

        const crumbRows = (res.breadcrumbs || []).map((b) => ({ ...b, node_type: 'FOLDER' }));
        state.breadcrumbs = await decryptNodeBatch(crumbRows);
        state.visibleNodes = await decryptNodeBatch(res.nodes || []);
        renderCurrentView();
    } catch (err) {
        showToast(err?.message || 'Klasör içeriği yüklenemedi.', 'error');
    }
}

function matchesTypeFilter(node, filter) {
    if (filter === 'all') return true;
    if (node.node_type === 'FOLDER') return false;
    const mime = (node.meta?.mime || '').toLowerCase();
    const name = (node.meta?.name || '').toLowerCase();
    if (filter === 'image') return mime.startsWith('image/');
    if (filter === 'video') return mime.startsWith('video/') || mime.startsWith('audio/');
    if (filter === 'archive') return /\.(zip|tar|gz|7z|rar|zst|bz2|xz|iso)$/i.test(name);
    if (filter === 'doc') {
        return mime === 'application/pdf'
            || mime.startsWith('text/')
            || /\.(pdf|doc|docx|xls|xlsx|ppt|pptx|md|txt|csv|json|xml|odt)$/i.test(name);
    }
    return true;
}

function sortNodes(list, sortBy) {
    const arr = [...list];
    arr.sort((a, b) => {
        if (a.node_type !== b.node_type) return a.node_type === 'FOLDER' ? -1 : 1;
        if (sortBy === 'name_asc') {
            return (a.meta?.name || '').localeCompare(b.meta?.name || '', 'tr', { sensitivity: 'base' });
        }
        if (sortBy === 'size_desc') {
            return (b.total_size || 0) - (a.total_size || 0);
        }
        return String(b.updated_at || '').localeCompare(String(a.updated_at || ''));
    });
    return arr;
}

function renderCurrentView() {
    const q = state.searchQuery.trim().toLowerCase();

    let listToRender = state.visibleNodes;
    if (q !== '') {
        listToRender = Array.from(decryptedIndex.values()).filter((n) => {
            const name = (n.meta?.name || '').toLowerCase();
            const notes = (n.meta?.notes || '').toLowerCase();
            const tags = (n.meta?.tags || []).join(' ').toLowerCase();
            return name.includes(q) || notes.includes(q) || tags.includes(q);
        });
    }

    if (state.typeFilter !== 'all') {
        listToRender = listToRender.filter((n) => matchesTypeFilter(n, state.typeFilter));
    }

    listToRender = sortNodes(listToRender, state.sortBy);

    driveView.renderBreadcrumbs({
        view: state.view,
        breadcrumbs: state.breadcrumbs,
        searchQuery: state.searchQuery.trim(),
    });
    driveView.renderNodes({
        nodes: listToRender,
        view: state.view,
        viewMode: state.viewMode,
        searchQuery: state.searchQuery.trim(),
    });

    if (state.inspectorOpen) {
        const inspected = state.inspectedNodeId
            ? (listToRender.find((n) => n.id === state.inspectedNodeId) || decryptedIndex.get(state.inspectedNodeId) || null)
            : null;
        driveView.renderInspector(inspected);
    }
}

// --- Encrypted Virtual Folder Creation & Recursive Folder Uploads ---
async function createEncryptedFolder(name, parentId) {
    const dek = await generateDek();
    const { enc_meta, meta_iv } = await encryptMetadata(
        { name, mime: 'inode/directory', size: 0, notes: '', tags: [] },
        dek,
        'FOLDER'
    );
    const wrapped_dek = await wrapDek(dek, kek);

    const res = await apiRequest('POST', '/nodes/folder', {
        parent_id: parentId,
        enc_meta,
        meta_iv,
        wrapped_dek,
    });
    return res.node;
}

/**
 * Recursively upload individual files, bulk multi-files, or complete nested folder trees!
 * Reconstructs exact encrypted 0-inode folder hierarchy top-down, reusing existing same-named folders.
 *
 * @param {Array<{file: File, relativePath: string}>} entries
 */
async function handleUploadEntries(entries) {
    if (!kek || !fingerprintKey) {
        showToast('Yükleme için önce kasayı açın.', 'warning');
        return;
    }
    if (!entries || entries.length === 0) return;

    const rootParentId = state.view === 'drive' ? state.currentParentId : null;

    // Map "parentId|folderNameLower" -> existing folder node ID so re-uploading merges cleanly
    /** @type {Map<string, string>} */
    const folderLookup = new Map();
    for (const n of decryptedIndex.values()) {
        if (n.node_type === 'FOLDER' && n.state === 'ACTIVE') {
            folderLookup.set(`${n.parent_id || 'ROOT'}|${(n.meta?.name || '').toLowerCase()}`, n.id);
        }
    }

    let createdFolders = 0;
    let enqueuedFiles = 0;

    // Sort entries so folder creation proceeds deterministically top-down
    const sorted = [...entries].sort((a, b) => a.relativePath.localeCompare(b.relativePath));

    for (const item of sorted) {
        const cleanPath = String(item.relativePath || item.file.name)
            .replace(/\\/g, '/')
            .replace(/^\/+/, '');
        const segments = cleanPath.split('/').filter((s) => s !== '' && s !== '.' && s !== '..');
        if (segments.length === 0) continue;

        const dirSegments = segments.slice(0, -1);
        let parentId = rootParentId;

        for (const dirName of dirSegments) {
            const key = `${parentId || 'ROOT'}|${dirName.toLowerCase()}`;
            let folderId = folderLookup.get(key);
            if (!folderId) {
                try {
                    const created = await createEncryptedFolder(dirName, parentId);
                    folderId = created.id;
                    folderLookup.set(key, folderId);
                    createdFolders++;
                } catch (err) {
                    showToast(`"${dirName}" klasörü oluşturulamadı: ${err.message}`, 'error');
                    break;
                }
            }
            parentId = folderId;
        }

        uploader.enqueue(item.file, { parentId });
        enqueuedFiles++;
    }

    if (createdFolders > 0) {
        showToast(`${createdFolders} sanal klasör oluşturuldu ve ${enqueuedFiles} dosya kuyruğa alındı.`, 'info');
        await Promise.all([refreshFullSearchIndex(), refreshStats()]);
        if (state.view === 'drive') {
            await loadView('drive', state.currentParentId);
        }
    } else if (enqueuedFiles > 1) {
        showToast(`${enqueuedFiles} dosya şifreli yükleme kuyruğuna eklendi.`, 'info');
    }
}

// --- Node CRUD Actions ---
async function handleCreateFolder() {
    if (!kek) return;
    modal.promptText({
        title: 'Yeni Sanal Klasör (0 inode)',
        label: 'Klasör Adı',
        placeholder: 'Örn: Projelerim',
        confirmLabel: 'Oluştur',
        onSubmit: async (name) => {
            await createEncryptedFolder(name, state.view === 'drive' ? state.currentParentId : null);
            showToast(`"${name}" klasörü oluşturuldu.`, 'success');
            await Promise.all([refreshFullSearchIndex(), refreshStats()]);
            await loadView('drive', state.currentParentId);
        },
    });
}

async function handleUpdateNodeMeta(node, patch) {
    if (!kek) return;
    const dek = dekCache.get(node.id) ?? (await unwrapDek(node.wrapped_dek, kek, true));
    const updatedMeta = { ...node.meta, ...patch };
    const { enc_meta, meta_iv } = await encryptMetadata(updatedMeta, dek, node.node_type);

    await apiRequest('PATCH', `/nodes/${encodeURIComponent(node.id)}`, {
        enc_meta,
        meta_iv,
    });
    showToast('Şifreli meta veri güncellendi.', 'success');
    await refreshFullSearchIndex();
    await loadView(state.view, state.currentParentId);
}

async function handleRenameNode(node) {
    if (!kek) return;
    modal.promptText({
        title: 'Yeniden Adlandır',
        label: 'Yeni Ad',
        initialValue: node.meta.name,
        confirmLabel: 'Kaydet',
        onSubmit: async (newName) => {
            await handleUpdateNodeMeta(node, { name: newName });
        },
    });
}

async function handleMoveNodes(nodeIds, targetParentId) {
    try {
        for (const id of nodeIds) {
            await apiRequest('PATCH', `/nodes/${encodeURIComponent(id)}`, {
                parent_id: targetParentId,
            });
        }
        driveView.clearSelection();
        showToast(`${nodeIds.length} öğe taşındı.`, 'success');
        await refreshFullSearchIndex();
        await loadView(state.view, state.currentParentId);
    } catch (err) {
        showToast(err?.message || 'Taşıma işlemi başarısız.', 'error');
    }
}

function handleOpenMoveModal(nodeIds) {
    const folders = Array.from(decryptedIndex.values()).filter((n) => n.node_type === 'FOLDER');
    modal.moveDialog({
        folders,
        excludeIds: new Set(nodeIds),
        currentParentId: state.currentParentId,
        onMove: async (targetParentId) => {
            await handleMoveNodes(nodeIds, targetParentId);
        },
    });
}

function handleSetTtl(node) {
    modal.ttlDialog({
        node,
        onSave: async (expiresAtIso) => {
            await apiRequest('PATCH', `/nodes/${encodeURIComponent(node.id)}`, {
                expires_at: expiresAtIso,
            });
            showToast(expiresAtIso ? 'TTL zamanlayıcısı kaydedildi.' : 'TTL zamanlayıcısı kaldırıldı.', 'success');
            await Promise.all([refreshFullSearchIndex(), refreshStats()]);
            await loadView(state.view, state.currentParentId);
        },
    });
}

async function handleTrashNodes(nodeIds) {
    try {
        for (const id of nodeIds) {
            await apiRequest('POST', `/nodes/${encodeURIComponent(id)}/trash`, {});
        }
        driveView.clearSelection();
        showToast(`${nodeIds.length} öğe çöp kutusuna taşındı.`, 'info');
        await Promise.all([refreshFullSearchIndex(), refreshStats()]);
        await loadView(state.view, state.currentParentId);
    } catch (err) {
        showToast(err?.message || 'Çöpe taşıma başarısız.', 'error');
    }
}

async function handleRestoreNodes(nodeIds) {
    try {
        for (const id of nodeIds) {
            await apiRequest('POST', `/nodes/${encodeURIComponent(id)}/restore`, {});
        }
        driveView.clearSelection();
        showToast(`${nodeIds.length} öğe geri yüklendi.`, 'success');
        await Promise.all([refreshFullSearchIndex(), refreshStats()]);
        await loadView(state.view, state.currentParentId);
    } catch (err) {
        showToast(err?.message || 'Geri yükleme başarısız.', 'error');
    }
}

function handleDestroyNodes(nodeIds) {
    modal.confirm({
        title: 'Kalıcı Kriptografik İmha (Crypto-Shredding)',
        message: `Seçili ${nodeIds.length} öğenin şifreleme anahtarları kalıcı olarak yok edilecek ve veriler geri döndürülemez biçimde silinecek. Devam edilsin mi?`,
        confirmLabel: 'Kalıcı Yok Et',
        danger: true,
        onConfirm: async () => {
            for (const id of nodeIds) {
                await apiRequest('DELETE', `/nodes/${encodeURIComponent(id)}`, null);
                dekCache.delete(id);
                decryptedIndex.delete(id);
            }
            driveView.clearSelection();
            showToast('Seçili öğeler kriptografik olarak imha edildi.', 'success');
            await Promise.all([refreshFullSearchIndex(), refreshStats()]);
            await loadView(state.view, state.currentParentId);
        },
    });
}

function handleEmptyTrash() {
    modal.confirm({
        title: 'Çöp Kutusunu Kalıcı Boşalt',
        message: 'Çöp kutusundaki tüm dosyaların şifreleme anahtarları kalıcı olarak yok edilecek. Bu işlem geri alınamaz.',
        confirmLabel: 'Tümünü Yok Et',
        danger: true,
        onConfirm: async () => {
            const res = await apiRequest('POST', '/nodes/trash/empty', {});
            showToast(`${res.shredded_count || 0} öğe kalıcı olarak imha edildi.`, 'success');
            await Promise.all([refreshFullSearchIndex(), refreshStats()]);
            await loadView('trash');
        },
    });
}

function handlePreviewNode(node) {
    if (node.total_size > PREVIEW_BLOB_LIMIT) {
        showToast('256 MB üzeri dosyalar RAM koruması için doğrudan diske akışla indirilir.', 'info');
        handleDownloadNode(node);
        return;
    }
    modal.openPreview({
        node,
        loadPreview: (onPct) => downloader.previewFile({ nodeId: node.id, onChunkProgress: onPct }),
        onDownload: (n) => handleDownloadNode(n),
    });
}

async function handleDownloadNode(node) {
    try {
        await downloader.downloadFile({
            nodeId: node.id,
            suggestedName: node.meta?.name || 'download',
            knownSize: node.total_size,
        });
    } catch (err) {
        showToast(err?.message || 'İndirme başarısız.', 'error');
    }
}

function handleShareNode(node) {
    modal.openShareModal({
        node,
        listShares: async (nodeId) => {
            const res = await apiRequest('GET', `/shares?node_id=${encodeURIComponent(nodeId)}`);
            return res.shares || [];
        },
        createShare: async (targetNode, { expiresAt, maxReads }) => {
            const dek = dekCache.get(targetNode.id) ?? (await unwrapDek(targetNode.wrapped_dek, kek, true));
            const { key: shareKey, fragment } = await generateShareKey();
            const wrapped_dek_share = await wrapDek(dek, shareKey);

            const res = await apiRequest('POST', '/shares', {
                node_id: targetNode.id,
                wrapped_dek_share,
                expires_at: expiresAt,
                max_reads: maxReads,
            });
            await refreshFullSearchIndex();
            await loadView(state.view, state.currentParentId);
            return `${window.location.origin}/s/${res.share.token}#${fragment}`;
        },
        revokeShare: async (token) => {
            await apiRequest('DELETE', `/shares/${encodeURIComponent(token)}`);
            await refreshFullSearchIndex();
            await loadView(state.view, state.currentParentId);
        },
    });
}

// --- Security & Authy 2FA / KEK Rotation Modal ---
function openSecuritySettings() {
    if (!state.user || !kek) return;
    modal.openSecurityModal({
        user: state.user,
        onSetup2fa: () => apiRequest('POST', '/auth/2fa/setup', {}),
        onEnable2fa: async (password, code) => {
            const res = await apiRequest('POST', '/auth/2fa/enable', { password, code });
            if (res.user) {
                state.user = res.user;
                syncTotpIndicator();
            }
            return res;
        },
        onDisable2fa: async (password, code) => {
            const res = await apiRequest('POST', '/auth/2fa/disable', { password, code });
            if (res.user) {
                state.user = res.user;
                syncTotpIndicator();
            }
            return res.user;
        },
        onRotateKek: async (loginPassword, newVaultPass) => {
            const keysRes = await apiRequest('GET', '/nodes/keys');
            const nodeKeys = keysRes.nodes || [];

            const newSalt = randomBytes(32);
            const iterations = Math.max(MIN_KDF_ITERATIONS, Number(state.user.kdf_iterations) || MIN_KDF_ITERATIONS);
            const newKeys = await deriveVaultKeys(newVaultPass, newSalt, iterations);
            const newKeyCheck = await createKeyCheck(newKeys.kek);

            const rewrapped_nodes = [];
            for (const item of nodeKeys) {
                const dek = await unwrapDek(item.wrapped_dek, kek, true);
                const newWrapped = await wrapDek(dek, newKeys.kek);
                rewrapped_nodes.push({ id: item.id, wrapped_dek: newWrapped });
            }

            const res = await apiRequest('POST', '/auth/vault-rotate', {
                login_password: loginPassword,
                kdf_salt: bytesToBase64(newSalt),
                kdf_iterations: iterations,
                key_check_enc: newKeyCheck.key_check_enc,
                key_check_iv: newKeyCheck.key_check_iv,
                rewrapped_nodes,
            });

            // Swap active RAM keys atomically after DB commit
            kek = newKeys.kek;
            fingerprintKey = newKeys.fingerprintKey;
            if (res.user) state.user = res.user;
            return res.rotated_nodes ?? rewrapped_nodes.length;
        },
        onChangeLoginPassword: (currentPassword, newPassword) =>
            apiRequest('POST', '/auth/password', {
                current_password: currentPassword,
                new_password: newPassword,
            }),
    });
}

// --- Command Palette (Ctrl+K / Cmd+K) ---
function openCommandPalette() {
    if (!kek) return;
    const overlay = document.getElementById('command-palette');
    const input = document.getElementById('cmd-input');
    if (!overlay || !input) return;

    overlay.classList.remove('hidden');
    input.value = '';
    renderCommandResults('');
    input.focus();
}

function closeCommandPalette() {
    document.getElementById('command-palette')?.classList.add('hidden');
}

function renderCommandResults(query) {
    const listEl = document.getElementById('cmd-results');
    if (!listEl) return;

    const q = query.trim().toLowerCase();

    const quickActions = [
        { iconHtml: icon('upload', 15), title: 'Dosya Yükle (Çoklu)', meta: 'Eylem', run: () => document.getElementById('hidden-file-input')?.click() },
        { iconHtml: icon('folderUp', 15), title: 'Klasör Ağacı Yükle', meta: 'Eylem', run: () => document.getElementById('hidden-folder-input')?.click() },
        { iconHtml: icon('folderPlus', 15), title: 'Yeni Sanal Klasör Oluştur', meta: '0 inode', run: () => handleCreateFolder() },
        { iconHtml: icon('shieldCheck', 15), title: 'Güvenlik, Authy 2FA & Kasa Parolası', meta: 'Ayarlar', run: () => openSecuritySettings() },
        { iconHtml: icon('barChart', 15), title: 'Depolama, Sıkıştırma & Inode İstatistikleri', meta: 'Görünüm', run: () => loadView('stats') },
        { iconHtml: icon('lock', 15), title: 'Kasayı Hemen Kilitle', meta: 'Ctrl+L', run: () => lockVault('Kasa komut paletinden kilitlendi.') },
        { iconHtml: icon(state.theme === 'dark' ? 'sun' : 'moon', 15), title: 'Tema Değiştir (Açık / Koyu)', meta: 'Görünüm', run: () => applyTheme(state.theme === 'dark' ? 'light' : 'dark') },
    ].filter((a) => !q || a.title.toLowerCase().includes(q));

    const matchedNodes = Array.from(decryptedIndex.values())
        .filter((n) => {
            if (!q) return false;
            const name = (n.meta?.name || '').toLowerCase();
            const tags = (n.meta?.tags || []).join(' ').toLowerCase();
            const notes = (n.meta?.notes || '').toLowerCase();
            return name.includes(q) || tags.includes(q) || notes.includes(q);
        })
        .slice(0, 12)
        .map((n) => ({
            iconHtml: fileIconHtmlFor(n, 15),
            title: n.meta?.name || 'İsimsiz',
            meta: n.node_type === 'FOLDER' ? 'Klasör' : formatBytes(n.total_size),
            run: () => (n.node_type === 'FOLDER' ? loadView('drive', n.id) : handlePreviewNode(n)),
        }));

    const items = [...matchedNodes, ...quickActions];
    if (items.length === 0) {
        listEl.innerHTML = '<div class="form-hint" style="padding:14px;text-align:center">Eşleşen dosya veya komut bulunamadı.</div>';
        return;
    }

    listEl.innerHTML = items.map((it, idx) => `
        <button type="button" class="cmd-item ${idx === 0 ? 'active' : ''}" data-cmd-idx="${idx}">
            <span class="cmd-item-left">
                ${it.iconHtml}
                <span class="cmd-item-title">${escapeHtml(it.title)}</span>
            </span>
            <span class="cmd-item-meta">${escapeHtml(it.meta)}</span>
        </button>
    `).join('');

    listEl.querySelectorAll('[data-cmd-idx]').forEach((btn) => {
        const it = items[Number(btn.dataset.cmdIdx)];
        btn.addEventListener('click', () => {
            closeCommandPalette();
            it?.run?.();
        });
    });
}

// --- Public Zero-Knowledge Share Recipient View (/s/<token>#<ShareKey>) ---
async function bootPublicShareView(shareToken) {
    const shareEl = document.getElementById('share-view');
    if (!shareEl) return;
    shareEl.classList.remove('hidden');

    const fragment = window.location.hash.replace(/^#/, '').trim();
    if (!fragment) {
        shareEl.innerHTML = `
            <div class="share-card">
                <div class="auth-brand">
                    <img src="/assets/img/icon.svg" alt="VaultX" width="42" height="42">
                    <div><h1>VaultX Paylaşım</h1><p class="auth-subtitle">Zero-Knowledge Uçtan Uca Şifreli Aktarım</p></div>
                </div>
                <div class="form-error">Bağlantıda şifre çözme anahtarı (<code>#ShareKey</code>) bulunamadı. Tam paylaşım bağlantısını kullandığınızdan emin olun.</div>
            </div>
        `;
        return;
    }

    shareEl.innerHTML = `
        <div class="share-card">
            <div class="auth-brand">
                <img src="/assets/img/icon.svg" alt="VaultX" width="42" height="42">
                <div><h1>VaultX Paylaşım</h1><p class="auth-subtitle">Zero-Knowledge Şifreli Dosya Çözülüyor...</p></div>
            </div>
            <div id="share-status" class="info-banner">Paylaşım meta verisi indiriliyor ve #ShareKey ile tarayıcınızda doğrulanıyor...</div>
        </div>
    `;

    try {
        const shareKey = await importShareKeyFromFragment(fragment);
        // Strip #ShareKey from visible browser address bar & history immediately (shoulder-surf protection)
        if (typeof history.replaceState === 'function') {
            history.replaceState(null, '', window.location.pathname);
        }

        const resp = await fetch(`${API_BASE}/shares/${encodeURIComponent(shareToken)}/manifest`);
        const manifest = await resp.json().catch(() => null);
        if (!resp.ok || !manifest) {
            throw new Error(manifest?.error?.message || 'Paylaşım bulunamadı, süresi doldu veya okuma limitine ulaştı.');
        }

        const dek = await unwrapDek(manifest.wrapped_dek_share, shareKey, false);
        const meta = await decryptMetadata(manifest.enc_meta, manifest.meta_iv, dek, 'FILE');
        const name = String(meta?.name || 'dosya');
        const mime = String(meta?.mime || 'application/octet-stream');
        const size = Number(manifest.total_size || 0);

        const shareDownloader = new VaultDownloader({
            onProgress: (t) => {
                const progEl = shareEl.querySelector('#share-dl-progress');
                if (progEl) {
                    progEl.classList.remove('hidden');
                    progEl.textContent = t.status === 'completed'
                        ? `İndirme tamamlandı (${formatBytes(t.totalBytes)}).`
                        : `Şifre çözülüyor & indiriliyor... %${t.percent} (${formatBytes(t.transferredBytes)} / ${formatBytes(t.totalBytes)})`;
                }
            },
        });

        // POST /grant atomically consumes 1 read (required for max_reads shares) & issues signed multi-chunk grant
        const grantUrl = `${API_BASE}/shares/${encodeURIComponent(shareToken)}/grant`;
        const chunkUrlBuilder = (idx) => `${API_BASE}/shares/${encodeURIComponent(shareToken)}/chunk/${idx}`;

        shareEl.innerHTML = `
            <div class="share-card">
                <div class="auth-brand">
                    <img src="/assets/img/icon.svg" alt="VaultX" width="42" height="42">
                    <div>
                        <h1>${escapeHtml(name)}</h1>
                        <p class="auth-subtitle">${formatBytes(size)} · ${escapeHtml(mime)} · Zero-Knowledge + AAD Doğrulandı</p>
                    </div>
                </div>
                <div class="info-banner">
                    Bu dosya sunucuda tamamen şifreli saklanır; tarayıcınız <code>#ShareKey</code> anahtarıyla yerel olarak çözer (anahtar adres çubuğundan temizlendi).
                    ${manifest.expires_at ? `<br><strong>Son geçerlilik:</strong> ${escapeHtml(manifest.expires_at)} UTC` : ''}
                    ${manifest.max_reads ? `<br><strong>Kalan okuma:</strong> ${Math.max(0, manifest.max_reads - manifest.read_count)} / ${manifest.max_reads}` : ''}
                </div>
                <div id="share-preview-slot" style="margin-bottom:16px"></div>
                <div id="share-dl-progress" class="info-banner hidden"></div>
                <div style="display:flex;gap:10px;flex-wrap:wrap">
                    <button type="button" class="btn btn-primary" id="btn-share-download">${icon('download', 15)}<span>Şifre Çöz ve İndir</span></button>
                    ${size <= PREVIEW_BLOB_LIMIT ? `<button type="button" class="btn btn-secondary" id="btn-share-preview">${icon('eye', 15)}<span>Tarayıcıda Önizle</span></button>` : ''}
                </div>
            </div>
        `;

        shareEl.querySelector('#btn-share-download')?.addEventListener('click', async () => {
            try {
                await shareDownloader.downloadFile({
                    suggestedName: name,
                    knownSize: size,
                    manifestUrl: grantUrl,
                    manifestMethod: 'POST',
                    chunkUrlBuilder,
                    unwrappingKey: shareKey,
                });
            } catch (err) {
                showToast(err?.message || 'İndirme başarısız.', 'error');
            }
        });

        let previewObjUrl = null;
        shareEl.querySelector('#btn-share-preview')?.addEventListener('click', async (ev) => {
            const btn = ev.currentTarget;
            btn.disabled = true;
            const slot = shareEl.querySelector('#share-preview-slot');
            slot.innerHTML = '<div class="form-hint">Yerel bellekte çözülüyor...</div>';
            try {
                if (previewObjUrl) URL.revokeObjectURL(previewObjUrl);
                const { blob, url } = await shareDownloader.previewFile({
                    manifestUrl: grantUrl,
                    manifestMethod: 'POST',
                    chunkUrlBuilder,
                    unwrappingKey: shareKey,
                });
                previewObjUrl = url;
                slot.innerHTML = '<div class="preview-stage" style="height:360px"></div>';
                const stage = slot.firstElementChild;
                const lowerMime = mime.toLowerCase();
                const safeRaster = ['image/png', 'image/jpeg', 'image/webp', 'image/gif', 'image/avif'].includes(lowerMime);

                if (safeRaster && url) {
                    const img = document.createElement('img');
                    img.src = url;
                    stage.appendChild(img);
                } else if ((lowerMime === 'application/pdf' || name.toLowerCase().endsWith('.pdf')) && await isVerifiedPdfBlob(blob)) {
                    if (url) URL.revokeObjectURL(url);
                    previewObjUrl = URL.createObjectURL(new Blob([blob], { type: 'application/pdf' }));
                    const iframe = document.createElement('iframe');
                    iframe.src = previewObjUrl;
                    iframe.referrerPolicy = 'no-referrer';
                    stage.appendChild(iframe);
                } else if (lowerMime.startsWith('video/') && url) {
                    const v = document.createElement('video');
                    v.src = url;
                    v.controls = true;
                    stage.appendChild(v);
                } else if (lowerMime.startsWith('audio/') && url) {
                    const a = document.createElement('audio');
                    a.src = url;
                    a.controls = true;
                    stage.appendChild(a);
                } else {
                    const pre = document.createElement('pre');
                    pre.className = 'preview-code';
                    pre.textContent = (await blob.text()).slice(0, 250_000);
                    stage.appendChild(pre);
                }
            } catch (err) {
                slot.innerHTML = `<div class="form-error">${escapeHtml(err?.message || 'Önizlenemedi.')}</div>`;
            } finally {
                btn.disabled = false;
            }
        });
    } catch (err) {
        shareEl.innerHTML = `
            <div class="share-card">
                <div class="auth-brand">
                    <img src="/assets/img/icon.svg" alt="VaultX" width="42" height="42">
                    <div><h1>VaultX Paylaşım</h1><p class="auth-subtitle">Erişim Hatası</p></div>
                </div>
                <div class="form-error">${escapeHtml(err?.message || 'Paylaşım çözülemedi.')}</div>
            </div>
        `;
    }
}

// --- Mobile Sidebar Controls ---
function openMobileSidebar() {
    document.getElementById('sidebar')?.classList.add('open');
    document.getElementById('sidebar-backdrop')?.classList.remove('hidden');
}

function closeMobileSidebar() {
    document.getElementById('sidebar')?.classList.remove('open');
    document.getElementById('sidebar-backdrop')?.classList.add('hidden');
}

// --- Bootstrap ---
async function boot() {
    applyTheme(state.theme);

    if ('serviceWorker' in navigator) {
        navigator.serviceWorker.register('/sw.js').catch(() => {});
    }

    const shareMatch = window.location.pathname.match(/^\/s\/([a-fA-F0-9]{32})\/?$/);
    if (shareMatch) {
        await bootPublicShareView(shareMatch[1]);
        return;
    }

    transferDrawer = new TransferDrawer({
        onPauseUpload: (id) => uploader.pause(id),
        onResumeUpload: (id) => uploader.resume(id),
        onCancelUpload: (id) => uploader.cancel(id),
        onCancelDownload: (id) => downloader.cancel(id),
        onClearFinished: () => {
            uploader.clearFinished();
            downloader.clearFinished();
        },
    });

    uploader = new VaultUploader({
        getKek: () => kek,
        getFingerprintKey: () => fingerprintKey,
        getCsrfToken: () => state.csrfToken,
        apiBase: API_BASE,
        concurrency: 2,
        onProgress: (task) => transferDrawer.upsertTask(task),
        onComplete: async (task) => {
            transferDrawer.upsertTask(task);
            showToast(`"${task.name}" şifrelenip yüklendi.`, 'success');
            await Promise.all([refreshFullSearchIndex(), refreshStats()]);
            if (state.view === 'drive') {
                await loadView('drive', state.currentParentId);
            }
        },
        onError: (task, err) => {
            transferDrawer.upsertTask(task);
            showToast(`Yükleme hatası (${task.name}): ${err.message}`, 'error');
        },
    });

    downloader = new VaultDownloader({
        getKek: () => kek,
        apiBase: API_BASE,
        onProgress: (task) => transferDrawer.upsertTask(task),
        onComplete: (task) => {
            transferDrawer.upsertTask(task);
            showToast(`"${task.name}" çözüldü ve indirildi.`, 'success');
        },
        onError: (task, err) => {
            transferDrawer.upsertTask(task);
            showToast(`İndirme hatası (${task.name}): ${err.message}`, 'error');
        },
    });

    driveView = new DriveView({
        onNavigateFolder: (folderId) => loadView('drive', folderId),
        onPreviewNode: (node) => handlePreviewNode(node),
        onDownloadNode: (node) => handleDownloadNode(node),
        onShareNode: (node) => handleShareNode(node),
        onRenameNode: (node) => handleRenameNode(node),
        onUpdateNodeMeta: (node, patch) => handleUpdateNodeMeta(node, patch),
        onOpenMoveModal: (ids) => handleOpenMoveModal(ids),
        onMoveNodes: (ids, targetParentId) => handleMoveNodes(ids, targetParentId),
        onSetTtl: (node) => handleSetTtl(node),
        onTrashNodes: (ids) => handleTrashNodes(ids),
        onRestoreNodes: (ids) => handleRestoreNodes(ids),
        onDestroyNodes: (ids) => handleDestroyNodes(ids),
        onEmptyTrash: () => handleEmptyTrash(),
        onUploadEntries: (entries) => handleUploadEntries(entries),
        onTriggerUploadPicker: () => document.getElementById('hidden-file-input')?.click(),
        onSelectionChange: (selectedNodes) => {
            const first = selectedNodes.length === 1 ? selectedNodes[0] : null;
            state.inspectedNodeId = first ? first.id : null;
            if (state.inspectorOpen) {
                driveView.renderInspector(first);
            }
        },
    });

    applyViewMode(state.viewMode);

    // Wire file & recursive folder inputs
    const fileInput = document.getElementById('hidden-file-input');
    const folderInput = document.getElementById('hidden-folder-input');

    document.getElementById('btn-upload-primary')?.addEventListener('click', () => fileInput?.click());
    document.getElementById('btn-upload-folder')?.addEventListener('click', () => folderInput?.click());

    fileInput?.addEventListener('change', () => {
        const entries = collectInputFiles(fileInput.files);
        if (entries.length > 0) handleUploadEntries(entries);
        fileInput.value = '';
    });

    folderInput?.addEventListener('change', () => {
        const entries = collectInputFiles(folderInput.files);
        if (entries.length > 0) handleUploadEntries(entries);
        folderInput.value = '';
    });

    // Shell buttons
    document.getElementById('btn-new-folder')?.addEventListener('click', () => handleCreateFolder());
    document.getElementById('btn-security-settings')?.addEventListener('click', () => openSecuritySettings());
    document.getElementById('btn-lock-vault')?.addEventListener('click', () => {
        lockVault('Kasa manuel olarak kilitlendi. RAM üzerindeki KEK temizlendi.');
    });
    document.getElementById('btn-logout')?.addEventListener('click', () => performLogout());
    document.getElementById('btn-view-grid')?.addEventListener('click', () => applyViewMode('grid'));
    document.getElementById('btn-view-list')?.addEventListener('click', () => applyViewMode('list'));
    document.getElementById('btn-toggle-inspector')?.addEventListener('click', () => toggleInspector());
    document.getElementById('btn-close-inspector')?.addEventListener('click', () => toggleInspector(false));
    document.getElementById('btn-open-cmd')?.addEventListener('click', () => openCommandPalette());
    document.getElementById('btn-theme-toggle')?.addEventListener('click', () => {
        applyTheme(state.theme === 'dark' ? 'light' : 'dark');
    });
    document.getElementById('btn-refresh')?.addEventListener('click', async () => {
        await Promise.all([refreshFullSearchIndex(), refreshStats()]);
        await loadView(state.view, state.currentParentId);
        showToast('Kasa yenilendi.', 'info', 1800);
    });

    // Sort & Type Filter Controls
    document.getElementById('sort-select')?.addEventListener('change', (e) => {
        state.sortBy = e.target.value;
        if (state.view !== 'stats') renderCurrentView();
    });

    document.querySelectorAll('#type-filter-pills [data-filter]').forEach((btn) => {
        btn.addEventListener('click', () => {
            state.typeFilter = btn.dataset.filter || 'all';
            document.querySelectorAll('#type-filter-pills [data-filter]').forEach((b) => {
                b.classList.toggle('active', b === btn);
            });
            if (state.view !== 'stats') renderCurrentView();
        });
    });

    // Sidebar nav
    document.querySelectorAll('.nav-item[data-nav]').forEach((btn) => {
        btn.addEventListener('click', () => {
            const target = btn.dataset.nav;
            state.searchQuery = '';
            const searchEl = document.getElementById('search-input');
            if (searchEl) searchEl.value = '';
            document.getElementById('btn-clear-search')?.classList.add('hidden');
            loadView(target, target === 'drive' ? null : state.currentParentId);
        });
    });

    // Mobile drawer
    document.getElementById('btn-open-sidebar')?.addEventListener('click', openMobileSidebar);
    document.getElementById('btn-close-sidebar')?.addEventListener('click', closeMobileSidebar);
    document.getElementById('sidebar-backdrop')?.addEventListener('click', closeMobileSidebar);

    // Command Palette input & backdrop
    const cmdOverlay = document.getElementById('command-palette');
    const cmdInput = document.getElementById('cmd-input');
    cmdOverlay?.addEventListener('click', (e) => {
        if (e.target === cmdOverlay) closeCommandPalette();
    });
    cmdInput?.addEventListener('input', () => renderCommandResults(cmdInput.value));
    cmdInput?.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
            e.preventDefault();
            document.querySelector('#cmd-results .cmd-item')?.click();
        }
    });

    // 0 ms Instant Client-Side Search
    const searchInput = document.getElementById('search-input');
    const clearSearchBtn = document.getElementById('btn-clear-search');
    searchInput?.addEventListener('input', () => {
        state.searchQuery = searchInput.value;
        clearSearchBtn?.classList.toggle('hidden', state.searchQuery === '');
        if (state.view === 'stats' && state.searchQuery.trim() !== '') {
            state.view = 'drive';
        }
        renderCurrentView();
    });
    clearSearchBtn?.addEventListener('click', () => {
        state.searchQuery = '';
        if (searchInput) searchInput.value = '';
        clearSearchBtn.classList.add('hidden');
        renderCurrentView();
    });

    // Pro File Manager Keyboard Shortcuts
    document.addEventListener('keydown', (e) => {
        const inInput = ['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName || '');
        const cmdOpen = !document.getElementById('command-palette')?.classList.contains('hidden');

        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && kek) {
            e.preventDefault();
            if (cmdOpen) closeCommandPalette();
            else openCommandPalette();
            return;
        }
        if (e.key === 'Escape') {
            if (cmdOpen) closeCommandPalette();
            else if (modal.isOpen()) modal.close();
            else {
                driveView.hideContextMenu();
                driveView.clearSelection();
            }
            return;
        }
        if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l' && kek) {
            e.preventDefault();
            lockVault('Kasa Ctrl+L kısayolu ile kilitlendi.');
            return;
        }
        if (inInput || modal.isOpen() || cmdOpen || !kek) return;

        if (e.key === '/') {
            e.preventDefault();
            searchInput?.focus();
        } else if (e.key === 'F2' && driveView.selectedIds.size === 1) {
            e.preventDefault();
            const [id] = Array.from(driveView.selectedIds);
            const node = state.visibleNodes.find((n) => n.id === id);
            if (node && node.state === 'ACTIVE') handleRenameNode(node);
        } else if (e.key === 'Delete' && driveView.selectedIds.size > 0 && state.view !== 'trash' && state.view !== 'stats') {
            e.preventDefault();
            handleTrashNodes(Array.from(driveView.selectedIds));
        } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'a' && state.view !== 'stats') {
            e.preventDefault();
            for (const n of state.visibleNodes) driveView.selectedIds.add(n.id);
            driveView._syncSelectionUi();
        }
    });

    startAutoLockWatcher();

    try {
        const session = await apiRequest('GET', '/auth/session');
        state.csrfToken = session.csrf_token || '';
        state.authenticated = Boolean(session.authenticated);
        state.requires2fa = Boolean(session.requires_2fa);
        state.allowRegistration = Boolean(session.allow_registration);
        state.user = session.user || null;
        showAuthGate();
    } catch (err) {
        showAuthGate(`Sunucu bağlantısı kurulamadı: ${err?.message || 'Bilinmeyen hata'}`);
    }
}

boot();
