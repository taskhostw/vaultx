/**
 * VaultX — Modals, Auth/Vault Lock Screens, In-Vault Lightbox Previewer, Share & Toast UI
 */

import { estimatePassphraseStrength, isVerifiedPdfBlob } from '../crypto.js';
import { icon } from './icons.js';
import { renderQrSvg } from './qrcode.js';
import { escapeHtml, formatBytes } from './transfer.js';

export function showToast(message, type = 'info', durationMs = 3600) {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = message;
    container.appendChild(el);

    setTimeout(() => {
        el.style.opacity = '0';
        el.style.transform = 'translateY(8px)';
        el.style.transition = 'opacity 180ms ease, transform 180ms ease';
        setTimeout(() => el.remove(), 200);
    }, durationMs);
}

export class ModalManager {
    constructor() {
        this.root = document.getElementById('modal-root');
        this._cleanupFn = null;

        this.root?.addEventListener('click', (e) => {
            if (e.target === this.root) {
                this.close();
            }
        });
    }

    isOpen() {
        return Boolean(this.root && !this.root.classList.contains('hidden'));
    }

    close() {
        if (typeof this._cleanupFn === 'function') {
            try {
                this._cleanupFn();
            } catch {
                // ignore
            }
            this._cleanupFn = null;
        }
        if (this.root) {
            this.root.classList.add('hidden');
            this.root.innerHTML = '';
        }
    }

    open({ title, bodyHtml, footerHtml = '', wide = false, onMount = null, onClose = null }) {
        this.close();
        if (!this.root) return;

        this._cleanupFn = onClose;
        this.root.innerHTML = `
            <div class="modal-box ${wide ? 'modal-wide' : ''}">
                <div class="modal-header">
                    <h2 class="modal-title">${escapeHtml(title)}</h2>
                    <button type="button" class="icon-btn" id="modal-close-btn" aria-label="Kapat">${icon('close', 16)}</button>
                </div>
                <div class="modal-body" id="modal-body-slot">${bodyHtml}</div>
                ${footerHtml ? `<div class="modal-footer">${footerHtml}</div>` : ''}
            </div>
        `;
        this.root.classList.remove('hidden');

        this.root.querySelector('#modal-close-btn')?.addEventListener('click', () => this.close());
        if (typeof onMount === 'function') {
            onMount(this.root);
        }
    }

    /**
     * Prompt modal for New Folder or Rename.
     */
    promptText({ title, label, placeholder = '', initialValue = '', confirmLabel = 'Kaydet', onSubmit }) {
        this.open({
            title,
            bodyHtml: `
                <form id="modal-prompt-form">
                    <div class="form-group">
                        <label class="form-label" for="modal-prompt-input">${escapeHtml(label)}</label>
                        <input id="modal-prompt-input" class="form-input" type="text" required maxlength="240" placeholder="${escapeHtml(placeholder)}" value="${escapeHtml(initialValue)}">
                    </div>
                    <div id="modal-prompt-err" class="form-error hidden"></div>
                </form>
            `,
            footerHtml: `
                <button type="button" class="btn btn-secondary" id="modal-cancel">İptal</button>
                <button type="submit" form="modal-prompt-form" class="btn btn-primary" id="modal-ok">${escapeHtml(confirmLabel)}</button>
            `,
            onMount: (root) => {
                const input = root.querySelector('#modal-prompt-input');
                const form = root.querySelector('#modal-prompt-form');
                const errEl = root.querySelector('#modal-prompt-err');
                const okBtn = root.querySelector('#modal-ok');

                root.querySelector('#modal-cancel')?.addEventListener('click', () => this.close());
                input?.focus();
                input?.select();

                form?.addEventListener('submit', async (e) => {
                    e.preventDefault();
                    const val = input.value.trim();
                    if (!val) return;
                    errEl.classList.add('hidden');
                    okBtn.disabled = true;
                    try {
                        await onSubmit(val);
                        this.close();
                    } catch (err) {
                        errEl.textContent = err?.message || 'İşlem başarısız.';
                        errEl.classList.remove('hidden');
                        okBtn.disabled = false;
                    }
                });
            },
        });
    }

    /**
     * Confirmation dialog (e.g., permanent Crypto-Shredding).
     */
    confirm({ title, message, confirmLabel = 'Onayla', danger = false, onConfirm }) {
        this.open({
            title,
            bodyHtml: `<p style="margin:0;color:var(--text-secondary)">${escapeHtml(message)}</p>`,
            footerHtml: `
                <button type="button" class="btn btn-secondary" id="modal-cancel">İptal</button>
                <button type="button" class="btn ${danger ? 'btn-danger' : 'btn-primary'}" id="modal-confirm">${escapeHtml(confirmLabel)}</button>
            `,
            onMount: (root) => {
                const btn = root.querySelector('#modal-confirm');
                root.querySelector('#modal-cancel')?.addEventListener('click', () => this.close());
                btn?.addEventListener('click', async () => {
                    btn.disabled = true;
                    try {
                        await onConfirm();
                        this.close();
                    } catch (err) {
                        showToast(err?.message || 'İşlem başarısız.', 'error');
                        btn.disabled = false;
                    }
                });
            },
        });
    }

    /**
     * Move node(s) to target virtual folder modal.
     */
    moveDialog({ folders, excludeIds, currentParentId, onMove }) {
        const selectable = folders.filter((f) => !excludeIds.has(f.id));
        const optionsHtml = [
            `<option value="" ${currentParentId === null ? 'selected' : ''}>Kök Dizin (Kasam)</option>`,
            ...selectable.map((f) =>
                `<option value="${escapeHtml(f.id)}" ${currentParentId === f.id ? 'selected' : ''}>/ ${escapeHtml(f.meta.name)}</option>`
            ),
        ].join('');

        this.open({
            title: 'Klasöre Taşı',
            bodyHtml: `
                <form id="modal-move-form">
                    <div class="form-group">
                        <label class="form-label" for="move-target-select">Hedef Sanal Klasör (0 inode)</label>
                        <select id="move-target-select" class="form-select">${optionsHtml}</select>
                    </div>
                </form>
            `,
            footerHtml: `
                <button type="button" class="btn btn-secondary" id="modal-cancel">İptal</button>
                <button type="submit" form="modal-move-form" class="btn btn-primary" id="modal-ok">Taşı</button>
            `,
            onMount: (root) => {
                root.querySelector('#modal-cancel')?.addEventListener('click', () => this.close());
                root.querySelector('#modal-move-form')?.addEventListener('submit', async (e) => {
                    e.preventDefault();
                    const btn = root.querySelector('#modal-ok');
                    btn.disabled = true;
                    const target = root.querySelector('#move-target-select').value || null;
                    try {
                        await onMove(target);
                        this.close();
                    } catch (err) {
                        showToast(err?.message || 'Taşıma başarısız.', 'error');
                        btn.disabled = false;
                    }
                });
            },
        });
    }

    /**
     * Set or clear TTL (auto crypto-shredding expiry) for a node.
     */
    ttlDialog({ node, onSave }) {
        const current = node.expires_at ? node.expires_at.replace(' ', 'T').slice(0, 16) : '';
        this.open({
            title: `Zamanlayıcı (TTL) — ${node.meta.name}`,
            bodyHtml: `
                <div class="info-banner">
                    Süre dolduğunda erişim anında kesilir ve Governor motoru şifreleme anahtarını kalıcı olarak yok eder (<strong>Crypto-Shredding</strong>).
                </div>
                <form id="modal-ttl-form">
                    <div class="form-group">
                        <label class="form-label">Hızlı Seçim</label>
                        <div style="display:flex;flex-wrap:wrap;gap:6px">
                            <button type="button" class="btn btn-secondary btn-sm" data-ttl-hours="1">1 Saat</button>
                            <button type="button" class="btn btn-secondary btn-sm" data-ttl-hours="24">24 Saat</button>
                            <button type="button" class="btn btn-secondary btn-sm" data-ttl-hours="168">7 Gün</button>
                            <button type="button" class="btn btn-secondary btn-sm" data-ttl-hours="720">30 Gün</button>
                            <button type="button" class="btn btn-ghost btn-sm" data-ttl-clear="1">Süreyi Kaldır</button>
                        </div>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="ttl-datetime">Bitiş Tarihi (UTC)</label>
                        <input type="datetime-local" id="ttl-datetime" class="form-input" value="${escapeHtml(current)}">
                    </div>
                </form>
            `,
            footerHtml: `
                <button type="button" class="btn btn-secondary" id="modal-cancel">İptal</button>
                <button type="submit" form="modal-ttl-form" class="btn btn-primary" id="modal-ok">Kaydet</button>
            `,
            onMount: (root) => {
                const input = root.querySelector('#ttl-datetime');
                root.querySelector('#modal-cancel')?.addEventListener('click', () => this.close());
                root.querySelectorAll('[data-ttl-hours]').forEach((btn) => {
                    btn.addEventListener('click', () => {
                        const hrs = Number(btn.dataset.ttlHours);
                        const dt = new Date(Date.now() + hrs * 3600 * 1000);
                        input.value = dt.toISOString().slice(0, 16);
                    });
                });
                root.querySelector('[data-ttl-clear]')?.addEventListener('click', () => {
                    input.value = '';
                });
                root.querySelector('#modal-ttl-form')?.addEventListener('submit', async (e) => {
                    e.preventDefault();
                    const ok = root.querySelector('#modal-ok');
                    ok.disabled = true;
                    const iso = input.value ? `${input.value}:00Z` : null;
                    try {
                        await onSave(iso);
                        this.close();
                    } catch (err) {
                        showToast(err?.message || 'TTL güncellenemedi.', 'error');
                        ok.disabled = false;
                    }
                });
            },
        });
    }

    /**
     * In-Vault Zero-Knowledge Decrypted Lightbox Previewer (Image, PDF, Text/Code, Audio, Video).
     */
    openPreview({ node, loadPreview, onDownload }) {
        let activeObjectUrl = null;

        this.open({
            title: `${node.meta.name} (${formatBytes(node.total_size)})`,
            wide: true,
            bodyHtml: `
                <div class="preview-stage" id="preview-stage">
                    <div style="text-align:center;color:var(--text-secondary)">
                        <div class="empty-icon-wrap" style="margin:0 auto 12px">${icon('unlock', 26)}</div>
                        <div id="preview-status">Parçalar tarayıcınızda AES-256-GCM ile çözülüyor...</div>
                    </div>
                </div>
            `,
            footerHtml: `
                <button type="button" class="btn btn-secondary" id="preview-close">Kapat</button>
                <button type="button" class="btn btn-primary" id="preview-download">${icon('download', 15)}<span>İndir</span></button>
            `,
            onClose: () => {
                if (activeObjectUrl) {
                    URL.revokeObjectURL(activeObjectUrl);
                    activeObjectUrl = null;
                }
            },
            onMount: async (root) => {
                const stage = root.querySelector('#preview-stage');
                const statusEl = root.querySelector('#preview-status');
                root.querySelector('#preview-close')?.addEventListener('click', () => this.close());
                root.querySelector('#preview-download')?.addEventListener('click', () => onDownload(node));

                try {
                    const { blob, url, meta } = await loadPreview((pct) => {
                        if (statusEl) statusEl.textContent = `Yerel şifre çözülüyor... %${pct}`;
                    });
                    activeObjectUrl = url;
                    const mime = (meta?.mime || '').toLowerCase();
                    const name = (meta?.name || '').toLowerCase();

                    stage.innerHTML = '';

                    const safeRasterImage = ['image/png', 'image/jpeg', 'image/webp', 'image/gif', 'image/avif'].includes(mime);

                    if (safeRasterImage && url) {
                        const img = document.createElement('img');
                        img.src = url;
                        img.alt = meta.name || 'Önizleme';
                        stage.appendChild(img);
                    } else if ((mime === 'application/pdf' || name.endsWith('.pdf')) && await isVerifiedPdfBlob(blob)) {
                        // Force strict application/pdf Blob type after %PDF- magic verification (blocks HTML/XSS MIME confusion)
                        if (url) URL.revokeObjectURL(url);
                        const safePdfUrl = URL.createObjectURL(new Blob([blob], { type: 'application/pdf' }));
                        activeObjectUrl = safePdfUrl;
                        const iframe = document.createElement('iframe');
                        iframe.src = safePdfUrl;
                        iframe.referrerPolicy = 'no-referrer';
                        iframe.title = meta.name || 'PDF';
                        stage.appendChild(iframe);
                    } else if (mime.startsWith('video/') && url) {
                        const video = document.createElement('video');
                        video.src = url;
                        video.controls = true;
                        video.autoplay = false;
                        stage.appendChild(video);
                    } else if (mime.startsWith('audio/') && url) {
                        const audio = document.createElement('audio');
                        audio.src = url;
                        audio.controls = true;
                        stage.appendChild(audio);
                    } else if (
                        mime.startsWith('text/')
                        || mime === 'image/svg+xml'
                        || ['application/json', 'application/xml', 'application/javascript'].includes(mime)
                        || /\.(md|txt|json|js|ts|php|py|sql|css|html|xml|svg|yml|yaml|sh|log|csv|ini|env)$/i.test(name)
                    ) {
                        const text = await blob.text();
                        const pre = document.createElement('pre');
                        pre.className = 'preview-code';
                        pre.textContent = text.slice(0, 500_000);
                        stage.appendChild(pre);
                    } else {
                        stage.innerHTML = `
                            <div style="text-align:center;color:var(--text-secondary)">
                                <div class="empty-icon-wrap" style="margin:0 auto 12px">${icon('file', 28)}</div>
                                <div style="font-weight:600;color:var(--text-primary);margin-bottom:6px">${escapeHtml(meta.name)}</div>
                                <div>Bu dosya türü tarayıcı içi önizleme desteklemiyor. Doğrudan şifre çözümlü olarak indirebilirsiniz.</div>
                            </div>
                        `;
                    }
                } catch (err) {
                    stage.innerHTML = `
                        <div class="form-error" style="max-width:480px">${escapeHtml(err?.message || 'Önizleme çözülemedi.')}</div>
                    `;
                }
            },
        });
    }

    /**
     * Zero-Knowledge Share Creation & Management Modal (URL #ShareKey Fragment).
     */
    openShareModal({ node, listShares, createShare, revokeShare }) {
        this.open({
            title: `Zero-Knowledge Paylaşım — ${node.meta.name}`,
            bodyHtml: `
                <div class="info-banner">
                    Paylaşım anahtarı (<code>#ShareKey</code>) URL fragment içinde tutulur ve <strong>sunucuya asla gönderilmez</strong>. Alıcı yalnızca bu tam bağlantıyla dosyayı yerel bellekte çözebilir.
                </div>
                <form id="share-create-form">
                    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">
                        <div class="form-group">
                            <label class="form-label" for="share-ttl-hours">Geçerlilik Süresi</label>
                            <select id="share-ttl-hours" class="form-select">
                                <option value="1">1 Saat</option>
                                <option value="24" selected>24 Saat</option>
                                <option value="168">7 Gün</option>
                                <option value="720">30 Gün</option>
                                <option value="">Süresiz</option>
                            </select>
                        </div>
                        <div class="form-group">
                            <label class="form-label" for="share-max-reads">Maks. Görüntüleme</label>
                            <input id="share-max-reads" class="form-input" type="number" min="1" max="10000" placeholder="Sınırsız">
                        </div>
                    </div>
                    <button type="submit" class="btn btn-primary btn-block" id="btn-create-share">${icon('link', 15)}<span>Güvenli Paylaşım Linki Oluştur</span></button>
                </form>

                <div id="share-created-wrap" class="hidden" style="margin-top:16px">
                    <label class="form-label">Yeni Paylaşım Bağlantısı (Yalnızca şimdi gösterilir — anahtar sunucuda saklanmaz!)</label>
                    <div class="share-link-box">
                        <input id="share-link-input" class="form-input" type="text" readonly>
                        <button type="button" class="btn btn-secondary" id="btn-copy-share">${icon('copy', 14)}<span>Kopyala</span></button>
                    </div>
                </div>

                <div style="margin-top:18px">
                    <div class="form-label" style="margin-bottom:8px">Aktif Paylaşımlar</div>
                    <div id="share-active-list" class="form-hint">Yükleniyor...</div>
                </div>
            `,
            footerHtml: `<button type="button" class="btn btn-secondary" id="share-close">Kapat</button>`,
            onMount: async (root) => {
                root.querySelector('#share-close')?.addEventListener('click', () => this.close());
                const listEl = root.querySelector('#share-active-list');
                const createdWrap = root.querySelector('#share-created-wrap');
                const linkInput = root.querySelector('#share-link-input');

                const renderList = async () => {
                    try {
                        const shares = await listShares(node.id);
                        if (!shares.length) {
                            listEl.innerHTML = '<div class="form-hint">Bu dosya için aktif paylaşım bağlantısı yok.</div>';
                            return;
                        }
                        listEl.innerHTML = shares.map((s) => `
                            <div class="share-list-item">
                                <div>
                                    <div><code>/s/${escapeHtml(s.token.slice(0, 12))}...</code></div>
                                    <div class="form-hint">
                                        Okuma: ${s.read_count}${s.max_reads ? ` / ${s.max_reads}` : ''} ·
                                        ${s.expires_at ? `Bitiş: ${escapeHtml(s.expires_at)} UTC` : 'Süresiz'}
                                    </div>
                                </div>
                                <button type="button" class="btn btn-danger btn-sm" data-revoke-token="${escapeHtml(s.token)}">İptal Et</button>
                            </div>
                        `).join('');

                        listEl.querySelectorAll('[data-revoke-token]').forEach((btn) => {
                            btn.addEventListener('click', async () => {
                                btn.disabled = true;
                                try {
                                    await revokeShare(btn.dataset.revokeToken);
                                    showToast('Paylaşım anahtarı imha edildi.', 'success');
                                    await renderList();
                                } catch (err) {
                                    showToast(err?.message || 'İptal edilemedi.', 'error');
                                    btn.disabled = false;
                                }
                            });
                        });
                    } catch (err) {
                        listEl.innerHTML = `<div class="form-hint">${escapeHtml(err?.message || 'Paylaşımlar alınamadı.')}</div>`;
                    }
                };

                await renderList();

                root.querySelector('#btn-copy-share')?.addEventListener('click', async () => {
                    try {
                        await navigator.clipboard.writeText(linkInput.value);
                        showToast('Paylaşım bağlantısı panoya kopyalandı.', 'success');
                    } catch {
                        linkInput.select();
                        document.execCommand('copy');
                        showToast('Bağlantı kopyalandı.', 'success');
                    }
                });

                root.querySelector('#share-create-form')?.addEventListener('submit', async (e) => {
                    e.preventDefault();
                    const btn = root.querySelector('#btn-create-share');
                    btn.disabled = true;
                    const hoursVal = root.querySelector('#share-ttl-hours').value;
                    const maxReadsVal = root.querySelector('#share-max-reads').value;
                    const expiresAt = hoursVal
                        ? new Date(Date.now() + Number(hoursVal) * 3600 * 1000).toISOString()
                        : null;
                    const maxReads = maxReadsVal ? Number(maxReadsVal) : null;

                    try {
                        const url = await createShare(node, { expiresAt, maxReads });
                        linkInput.value = url;
                        createdWrap.classList.remove('hidden');
                        showToast('Zero-Knowledge paylaşım linki oluşturuldu.', 'success');
                        await renderList();
                    } catch (err) {
                        showToast(err?.message || 'Paylaşım oluşturulamadı.', 'error');
                    } finally {
                        btn.disabled = false;
                    }
                });
            },
        });
    }

    /**
     * Security & Account Settings Modal:
     *   Tab 1: Authy / RFC 6238 TOTP 2FA (local SVG QR + manual Base32 + 8 one-time recovery codes)
     *   Tab 2: Zero-Knowledge Vault Passphrase (KEK) Rotation (re-wraps DEKs without re-uploading chunks)
     *   Tab 3: Account Login Password Change
     */
    openSecurityModal({ user, onSetup2fa, onEnable2fa, onDisable2fa, onRotateKek, onChangeLoginPassword }) {
        let activeTab = '2fa';
        let currentUser = { ...user };
        let setupData = null;

        this.open({
            title: 'Güvenlik, Authy 2FA & Anahtar Yönetimi',
            bodyHtml: `
                <div class="settings-tabs">
                    <button type="button" class="settings-tab active inline-flex-gap" data-sec-tab="2fa">${icon('shieldCheck', 14)}<span>Authy / 2FA</span></button>
                    <button type="button" class="settings-tab inline-flex-gap" data-sec-tab="kek">${icon('key', 14)}<span>Kasa Parolası</span></button>
                    <button type="button" class="settings-tab inline-flex-gap" data-sec-tab="login">${icon('lock', 14)}<span>Giriş Parolası</span></button>
                </div>
                <div id="sec-tab-body"></div>
            `,
            footerHtml: `<button type="button" class="btn btn-secondary" id="sec-close">Kapat</button>`,
            onMount: (root) => {
                root.querySelector('#sec-close')?.addEventListener('click', () => this.close());
                const bodySlot = root.querySelector('#sec-tab-body');

                const renderTab = () => {
                    root.querySelectorAll('[data-sec-tab]').forEach((t) => {
                        t.classList.toggle('active', t.dataset.secTab === activeTab);
                    });

                    if (activeTab === '2fa') {
                        render2faTab();
                    } else if (activeTab === 'kek') {
                        renderKekTab();
                    } else {
                        renderLoginPwdTab();
                    }
                };

                const render2faTab = () => {
                    if (currentUser.totp_enabled) {
                        bodySlot.innerHTML = `
                            <div class="info-banner" style="border-color:rgba(16,185,129,0.4);background:var(--success-soft)">
                                <strong class="inline-flex-gap">${icon('shieldCheck', 15)}<span>Authy / TOTP 2FA Aktif</span></strong><br>
                                Hesabınız 6 haneli zaman tabanlı doğrulama kodu ve tek kullanımlık kurtarma kodları ile korunuyor.
                                Kalan kurtarma kodu: <strong>${Number(currentUser.recovery_codes_remaining || 0)}</strong>
                            </div>
                            <form id="sec-disable-2fa-form">
                                <div class="form-group">
                                    <label class="form-label" for="d2fa-pass">Hesap Giriş Parolası</label>
                                    <input id="d2fa-pass" class="form-input" type="password" required autocomplete="current-password">
                                </div>
                                <div class="form-group">
                                    <label class="form-label" for="d2fa-code">Authy 6 Haneli Kod (veya Kurtarma Kodu)</label>
                                    <input id="d2fa-code" class="form-input" type="text" required autocomplete="one-time-code" placeholder="123456">
                                </div>
                                <div id="d2fa-err" class="form-error hidden"></div>
                                <button type="submit" class="btn btn-danger btn-block" id="d2fa-btn">2FA Korumasını Kapat</button>
                            </form>
                        `;
                        bodySlot.querySelector('#sec-disable-2fa-form')?.addEventListener('submit', async (e) => {
                            e.preventDefault();
                            const errEl = bodySlot.querySelector('#d2fa-err');
                            const btn = bodySlot.querySelector('#d2fa-btn');
                            errEl.classList.add('hidden');
                            btn.disabled = true;
                            try {
                                const updated = await onDisable2fa(
                                    bodySlot.querySelector('#d2fa-pass').value,
                                    bodySlot.querySelector('#d2fa-code').value.trim()
                                );
                                if (updated) currentUser = { ...updated };
                                setupData = null;
                                showToast('2FA devre dışı bırakıldı.', 'info');
                                render2faTab();
                            } catch (err) {
                                errEl.textContent = err?.message || '2FA kapatılamadı.';
                                errEl.classList.remove('hidden');
                                btn.disabled = false;
                            }
                        });
                        return;
                    }

                    if (!setupData) {
                        bodySlot.innerHTML = `
                            <div class="info-banner">
                                <strong>Authy</strong>, Google Authenticator veya 1Password ile uyumlu RFC 6238 TOTP 2FA etkinleştirin.
                                QR kod <strong>%100 tarayıcınızda yerel SVG</strong> olarak çizilir — gizli anahtar dış servislere asla gönderilmez.
                            </div>
                            <button type="button" class="btn btn-primary btn-block" id="btn-start-2fa">${icon('smartphone', 15)}<span>Authy / TOTP Kurulumunu Başlat</span></button>
                        `;
                        bodySlot.querySelector('#btn-start-2fa')?.addEventListener('click', async (ev) => {
                            ev.currentTarget.disabled = true;
                            try {
                                setupData = await onSetup2fa();
                                render2faTab();
                            } catch (err) {
                                showToast(err?.message || 'Kurulum başlatılamadı.', 'error');
                                ev.currentTarget.disabled = false;
                            }
                        });
                        return;
                    }

                    const qrSvg = renderQrSvg(setupData.otpauth_uri, 210);
                    bodySlot.innerHTML = `
                        <div class="qr-wrap">
                            ${qrSvg}
                            <div class="form-hint">Authy uygulamasında <strong>+ Hesap Ekle → QR Kodu Tara</strong> adımıyla tarayın veya anahtarı elle girin:</div>
                            <div class="secret-mono">${escapeHtml(setupData.secret)}</div>
                            <button type="button" class="btn btn-secondary btn-sm" id="btn-copy-totp-secret">Anahtarı Kopyala</button>
                        </div>
                        <form id="sec-enable-2fa-form">
                            <div class="form-group">
                                <label class="form-label" for="e2fa-pass">Hesap Giriş Parolanız</label>
                                <input id="e2fa-pass" class="form-input" type="password" required autocomplete="current-password">
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="e2fa-code">Authy'deki 6 Haneli Kod</label>
                                <input id="e2fa-code" class="form-input" type="text" inputmode="numeric" pattern="[0-9\\s]{6,8}" maxlength="8" required autocomplete="one-time-code" placeholder="000000">
                            </div>
                            <div id="e2fa-err" class="form-error hidden"></div>
                            <button type="submit" class="btn btn-primary btn-block" id="e2fa-btn">${icon('shieldCheck', 15)}<span>Doğrula ve 2FA'yı Etkinleştir</span></button>
                        </form>
                    `;

                    bodySlot.querySelector('#btn-copy-totp-secret')?.addEventListener('click', async () => {
                        try {
                            await navigator.clipboard.writeText(setupData.secret);
                            showToast('Base32 TOTP anahtarı kopyalandı.', 'success');
                        } catch {
                            showToast('Kopyalama desteklenmiyor.', 'warning');
                        }
                    });

                    bodySlot.querySelector('#sec-enable-2fa-form')?.addEventListener('submit', async (e) => {
                        e.preventDefault();
                        const errEl = bodySlot.querySelector('#e2fa-err');
                        const btn = bodySlot.querySelector('#e2fa-btn');
                        errEl.classList.add('hidden');
                        btn.disabled = true;
                        try {
                            const res = await onEnable2fa(
                                bodySlot.querySelector('#e2fa-pass').value,
                                bodySlot.querySelector('#e2fa-code').value.trim()
                            );
                            if (res.user) currentUser = { ...res.user };
                            setupData = null;
                            const codes = res.recovery_codes || [];
                            bodySlot.innerHTML = `
                                <div class="info-banner" style="border-color:rgba(16,185,129,0.45);background:var(--success-soft)">
                                    <strong class="inline-flex-gap">${icon('shieldCheck', 15)}<span>Authy 2FA Başarıyla Etkinleştirildi</span></strong><br>
                                    Aşağıdaki 8 tek kullanımlık kurtarma kodunu güvenli bir yere kaydedin. <strong>Yalnızca şimdi gösterilirler.</strong>
                                </div>
                                <div class="recovery-grid">
                                    ${codes.map((c) => `<div class="recovery-code">${escapeHtml(c)}</div>`).join('')}
                                </div>
                                <button type="button" class="btn btn-secondary btn-block" id="btn-copy-recovery">${icon('copy', 14)}<span>Tüm Kurtarma Kodlarını Kopyala</span></button>
                            `;
                            bodySlot.querySelector('#btn-copy-recovery')?.addEventListener('click', async () => {
                                await navigator.clipboard.writeText(codes.join('\n'));
                                showToast('Kurtarma kodları panoya kopyalandı.', 'success');
                            });
                            showToast('Authy 2FA etkinleştirildi.', 'success');
                        } catch (err) {
                            errEl.textContent = err?.message || 'Doğrulama başarısız.';
                            errEl.classList.remove('hidden');
                            btn.disabled = false;
                        }
                    });
                };

                const renderKekTab = () => {
                    bodySlot.innerHTML = `
                        <div class="info-banner">
                            Zarf şifreleme sayesinde 60 GB+ dosyalarınızı yeniden yüklemeden tüm <code>DEK</code> anahtarlarını yeni kasa parolanızla (<code>KEK</code>) saniyeler içinde atomik olarak yeniden sarabilirsiniz.
                        </div>
                        <form id="sec-rotate-kek-form">
                            <div class="form-group">
                                <label class="form-label" for="rkek-login-pass">Hesap Giriş Parolanız</label>
                                <input id="rkek-login-pass" class="form-input" type="password" required autocomplete="current-password">
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="rkek-new">Yeni Zero-Knowledge Kasa Parolası (en az 14 karakter önerilir)</label>
                                <input id="rkek-new" class="form-input" type="password" required minlength="10" autocomplete="new-password">
                                <div class="strength-track"><div class="strength-fill" id="rkek-strength-fill" style="width:0%"></div></div>
                                <div class="form-hint" id="rkek-strength-label">Entropi ölçümü bekleniyor...</div>
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="rkek-confirm">Yeni Kasa Parolası (Tekrar)</label>
                                <input id="rkek-confirm" class="form-input" type="password" required minlength="10" autocomplete="new-password">
                            </div>
                            <div id="rkek-err" class="form-error hidden"></div>
                            <button type="submit" class="btn btn-primary btn-block" id="rkek-btn">${icon('refresh', 15)}<span>Kasa Parolasını &amp; Tüm DEK'leri Döndür</span></button>
                        </form>
                    `;

                    const newInput = bodySlot.querySelector('#rkek-new');
                    const fillEl = bodySlot.querySelector('#rkek-strength-fill');
                    const lblEl = bodySlot.querySelector('#rkek-strength-label');

                    newInput?.addEventListener('input', () => {
                        const st = estimatePassphraseStrength(newInput.value);
                        fillEl.style.width = `${st.score * 25}%`;
                        fillEl.style.background = st.color;
                        lblEl.textContent = `${st.label} (~${st.bits} bit entropi)`;
                    });

                    bodySlot.querySelector('#sec-rotate-kek-form')?.addEventListener('submit', async (e) => {
                        e.preventDefault();
                        const errEl = bodySlot.querySelector('#rkek-err');
                        const btn = bodySlot.querySelector('#rkek-btn');
                        const p1 = newInput.value;
                        const p2 = bodySlot.querySelector('#rkek-confirm').value;
                        errEl.classList.add('hidden');

                        if (p1 !== p2) {
                            errEl.textContent = 'Yeni kasa parolaları eşleşmiyor.';
                            errEl.classList.remove('hidden');
                            return;
                        }
                        btn.disabled = true;
                        btn.textContent = 'PBKDF2-SHA256 türetiliyor & DEK anahtarları yeniden sarılıyor...';
                        try {
                            const count = await onRotateKek(bodySlot.querySelector('#rkek-login-pass').value, p1);
                            showToast(`Kasa parolası güncellendi (${count} düğüm anahtarı atomik yeniden sarıldı).`, 'success');
                            this.close();
                        } catch (err) {
                            errEl.textContent = err?.message || 'Kasa parolası değiştirilemedi.';
                            errEl.classList.remove('hidden');
                            btn.disabled = false;
                            btn.innerHTML = `${icon('refresh', 15)}<span>Kasa Parolasını &amp; Tüm DEK'leri Döndür</span>`;
                        }
                    });
                };

                const renderLoginPwdTab = () => {
                    bodySlot.innerHTML = `
                        <div class="info-banner">
                            Hesap giriş parolanız (Argon2id) kasa şifreleme anahtarınızdan (<code>KEK</code>) tamamen bağımsızdır.
                        </div>
                        <form id="sec-login-pwd-form">
                            <div class="form-group">
                                <label class="form-label" for="lpwd-cur">Mevcut Giriş Parolası</label>
                                <input id="lpwd-cur" class="form-input" type="password" required autocomplete="current-password">
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="lpwd-new">Yeni Giriş Parolası (min 10 karakter)</label>
                                <input id="lpwd-new" class="form-input" type="password" required minlength="10" autocomplete="new-password">
                            </div>
                            <div class="form-group">
                                <label class="form-label" for="lpwd-confirm">Yeni Giriş Parolası (Tekrar)</label>
                                <input id="lpwd-confirm" class="form-input" type="password" required minlength="10" autocomplete="new-password">
                            </div>
                            <div id="lpwd-err" class="form-error hidden"></div>
                            <button type="submit" class="btn btn-primary btn-block" id="lpwd-btn">Giriş Parolasını Güncelle</button>
                        </form>
                    `;
                    bodySlot.querySelector('#sec-login-pwd-form')?.addEventListener('submit', async (e) => {
                        e.preventDefault();
                        const errEl = bodySlot.querySelector('#lpwd-err');
                        const btn = bodySlot.querySelector('#lpwd-btn');
                        const cur = bodySlot.querySelector('#lpwd-cur').value;
                        const n1 = bodySlot.querySelector('#lpwd-new').value;
                        const n2 = bodySlot.querySelector('#lpwd-confirm').value;
                        errEl.classList.add('hidden');
                        if (n1 !== n2) {
                            errEl.textContent = 'Yeni parolalar eşleşmiyor.';
                            errEl.classList.remove('hidden');
                            return;
                        }
                        btn.disabled = true;
                        try {
                            await onChangeLoginPassword(cur, n1);
                            showToast('Hesap giriş parolası güncellendi.', 'success');
                            this.close();
                        } catch (err) {
                            errEl.textContent = err?.message || 'Parola güncellenemedi.';
                            errEl.classList.remove('hidden');
                            btn.disabled = false;
                        }
                    });
                };

                root.querySelectorAll('[data-sec-tab]').forEach((tab) => {
                    tab.addEventListener('click', () => {
                        activeTab = tab.dataset.secTab;
                        renderTab();
                    });
                });

                renderTab();
            },
        });
    }
}
