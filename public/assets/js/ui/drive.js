/**
 * VaultX — Pro File Manager Explorer UI
 * 100% vector SVG icons (zero emojis), Grid/List views, Drag&Drop folders, Right Inspector & Telemetry.
 */

import { collectDroppedEntries } from '../uploader.js';
import { fileTypeIconHtml, icon } from './icons.js';
import { escapeHtml, formatBytes } from './transfer.js';

export function fileIconHtmlFor(node, size = 20) {
    return fileTypeIconHtml(node, size, 'file-icon-badge');
}

export function formatShortDate(sqlUtc) {
    if (!sqlUtc) return '-';
    const d = new Date(sqlUtc.includes('T') ? sqlUtc : `${sqlUtc.replace(' ', 'T')}Z`);
    if (Number.isNaN(d.getTime())) return sqlUtc;
    return d.toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'short' });
}

export function formatRemainingTtl(sqlUtc) {
    if (!sqlUtc) return '';
    const ms = new Date(`${sqlUtc.replace(' ', 'T')}Z`).getTime() - Date.now();
    if (ms <= 0) return 'Süresi doldu';
    const mins = Math.floor(ms / 60000);
    if (mins < 60) return `${mins} dk`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 48) return `${hrs} sa`;
    return `${Math.floor(hrs / 24)} gün`;
}

export class DriveView {
    constructor(callbacks) {
        this.cb = callbacks;
        this.container = document.getElementById('drive-container');
        this.breadcrumbsEl = document.getElementById('breadcrumbs');
        this.subbarActionsEl = document.getElementById('subbar-actions');
        this.selectionBarEl = document.getElementById('selection-bar');
        this.selectionCountEl = document.getElementById('selection-count');
        this.selectionActionsEl = document.getElementById('selection-actions');
        this.contextMenuEl = document.getElementById('context-menu');
        this.canvasEl = document.getElementById('workspace-canvas');
        this.dropOverlayEl = document.getElementById('drop-overlay');

        /** @type {Set<string>} */
        this.selectedIds = new Set();
        this._lastClickedId = null;
        this._currentNodes = [];
        this._currentView = 'drive';
        this._dragCounter = 0;

        this._bindGlobalEvents();
    }

    _bindGlobalEvents() {
        document.addEventListener('click', (e) => {
            if (this.contextMenuEl && !this.contextMenuEl.contains(e.target)) {
                this.hideContextMenu();
            }
        });

        window.addEventListener('resize', () => this.hideContextMenu());

        document.getElementById('btn-clear-selection')?.addEventListener('click', () => {
            this.clearSelection();
        });

        this.canvasEl?.addEventListener('dragenter', (e) => {
            if (!e.dataTransfer?.types?.includes('Files')) return;
            e.preventDefault();
            this._dragCounter++;
            this.dropOverlayEl?.classList.remove('hidden');
        });

        this.canvasEl?.addEventListener('dragover', (e) => {
            if (!e.dataTransfer?.types?.includes('Files')) return;
            e.preventDefault();
            e.dataTransfer.dropEffect = 'copy';
        });

        this.canvasEl?.addEventListener('dragleave', (e) => {
            if (!e.dataTransfer?.types?.includes('Files')) return;
            this._dragCounter = Math.max(0, this._dragCounter - 1);
            if (this._dragCounter === 0) {
                this.dropOverlayEl?.classList.add('hidden');
            }
        });

        this.canvasEl?.addEventListener('drop', async (e) => {
            if (!e.dataTransfer?.types?.includes('Files')) return;
            e.preventDefault();
            this._dragCounter = 0;
            this.dropOverlayEl?.classList.add('hidden');
            const entries = await collectDroppedEntries(e.dataTransfer);
            if (entries.length > 0) {
                this.cb.onUploadEntries?.(entries);
            }
        });
    }

    clearSelection() {
        this.selectedIds.clear();
        this._lastClickedId = null;
        this._syncSelectionUi();
    }

    hideContextMenu() {
        this.contextMenuEl?.classList.add('hidden');
    }

    renderBreadcrumbs({ view, breadcrumbs, searchQuery }) {
        if (!this.breadcrumbsEl || !this.subbarActionsEl) return;

        if (searchQuery) {
            this.breadcrumbsEl.innerHTML = `<span class="crumb-btn current inline-flex-gap">${icon('search', 15)} <span>Arama: "${escapeHtml(searchQuery)}"</span></span>`;
            this.subbarActionsEl.innerHTML = '';
            return;
        }

        if (view === 'trash') {
            this.breadcrumbsEl.innerHTML = `<span class="crumb-btn current inline-flex-gap">${icon('trash', 15)} <span>Çöp Kutusu</span></span>`;
            this.subbarActionsEl.innerHTML = `
                <button type="button" class="btn btn-danger btn-sm" id="btn-empty-trash">${icon('flame', 14)}<span>Çöp Kutusunu Boşalt</span></button>
            `;
            this.subbarActionsEl.querySelector('#btn-empty-trash')?.addEventListener('click', () => this.cb.onEmptyTrash?.());
            return;
        }

        if (view === 'expiring') {
            this.breadcrumbsEl.innerHTML = `<span class="crumb-btn current inline-flex-gap">${icon('clock', 15)} <span>Süreli Dosyalar (TTL)</span></span>`;
            this.subbarActionsEl.innerHTML = '';
            return;
        }

        if (view === 'shared') {
            this.breadcrumbsEl.innerHTML = `<span class="crumb-btn current inline-flex-gap">${icon('link', 15)} <span>Paylaşılan Dosyalar</span></span>`;
            this.subbarActionsEl.innerHTML = '';
            return;
        }

        if (view === 'stats') {
            this.breadcrumbsEl.innerHTML = `<span class="crumb-btn current inline-flex-gap">${icon('barChart', 15)} <span>Depolama, Sıkıştırma &amp; Inode Sağlığı</span></span>`;
            this.subbarActionsEl.innerHTML = '';
            return;
        }

        const parts = [
            `<button type="button" class="crumb-btn inline-flex-gap ${breadcrumbs.length === 0 ? 'current' : ''}" data-crumb-id="">${icon('vault', 15)}<span>Kasam</span></button>`,
        ];
        breadcrumbs.forEach((b, idx) => {
            const isLast = idx === breadcrumbs.length - 1;
            parts.push(`<span class="crumb-sep">${icon('chevronRight', 14)}</span>`);
            parts.push(
                `<button type="button" class="crumb-btn ${isLast ? 'current' : ''}" data-crumb-id="${escapeHtml(b.id)}">${escapeHtml(b.meta.name)}</button>`
            );
        });

        this.breadcrumbsEl.innerHTML = parts.join('');
        this.subbarActionsEl.innerHTML = '';

        this.breadcrumbsEl.querySelectorAll('[data-crumb-id]').forEach((btn) => {
            const targetId = btn.dataset.crumbId || null;
            btn.addEventListener('click', () => this.cb.onNavigateFolder?.(targetId));

            btn.addEventListener('dragover', (e) => {
                if (!e.dataTransfer?.types?.includes('application/x-vaultx-nodes')) return;
                e.preventDefault();
                btn.classList.add('drop-target');
            });
            btn.addEventListener('dragleave', () => btn.classList.remove('drop-target'));
            btn.addEventListener('drop', (e) => {
                if (!e.dataTransfer?.types?.includes('application/x-vaultx-nodes')) return;
                e.preventDefault();
                btn.classList.remove('drop-target');
                const ids = JSON.parse(e.dataTransfer.getData('application/x-vaultx-nodes') || '[]');
                if (ids.length > 0) {
                    this.cb.onMoveNodes?.(ids, targetId);
                }
            });
        });
    }

    renderNodes({ nodes, view, viewMode, searchQuery }) {
        if (!this.container) return;
        this._currentNodes = nodes;
        this._currentView = view;

        const validSet = new Set(nodes.map((n) => n.id));
        for (const sid of Array.from(this.selectedIds)) {
            if (!validSet.has(sid)) this.selectedIds.delete(sid);
        }
        this._syncSelectionUi();

        if (nodes.length === 0) {
            this.container.innerHTML = this._emptyStateHtml(view, searchQuery);
            this.container.querySelector('#btn-empty-upload')?.addEventListener('click', () => this.cb.onTriggerUploadPicker?.());
            return;
        }

        const folders = nodes.filter((n) => n.node_type === 'FOLDER');
        const files = nodes.filter((n) => n.node_type === 'FILE');

        if (viewMode === 'list') {
            this.container.innerHTML = this._renderListTable([...folders, ...files]);
        } else {
            let html = '';
            if (folders.length > 0) {
                html += `<div class="section-heading">Klasörler (${folders.length})</div>`;
                html += `<div class="drive-grid">${folders.map((n) => this._renderFolderCard(n)).join('')}</div>`;
            }
            if (files.length > 0) {
                html += `<div class="section-heading">Dosyalar (${files.length})</div>`;
                html += `<div class="drive-grid">${files.map((n) => this._renderFileCard(n)).join('')}</div>`;
            }
            this.container.innerHTML = html;
        }

        this._bindNodeElements();
    }

    renderStatsView(stats) {
        if (!this.container) return;
        this.clearSelection();

        const u = stats.user || {};
        const s = stats.storage || {};
        const metrics = stats.metrics || {};

        const totalPack = (s.live_bytes || 0) + (s.dead_bytes || 0);
        const livePct = totalPack > 0 ? Math.round((s.live_bytes / totalPack) * 100) : 100;
        const deadPct = totalPack > 0 ? (100 - livePct) : 0;

        const metricRows = Object.entries(metrics).map(([k, v]) => `
            <tr>
                <td>${escapeHtml(k)}</td>
                <td>${escapeHtml(v.value)} <span style="opacity:.6">(${escapeHtml(v.updated_at)} UTC)</span></td>
            </tr>
        `).join('');

        const slabsDetail = Array.isArray(stats.slabs_detail) ? stats.slabs_detail : [];
        const slabRowsHtml = slabsDetail.map((sl) => {
            const st = (sl.live_bytes || 0) + (sl.dead_bytes || 0);
            const sLivePct = st > 0 ? Math.round((sl.live_bytes / st) * 100) : 100;
            const sDeadPct = st > 0 ? (100 - sLivePct) : 0;
            return `
                <div style="margin-bottom:12px">
                    <div style="display:flex;justify-content:space-between;font-size:12.5px;margin-bottom:4px;gap:8px;flex-wrap:wrap">
                        <span><strong>#${sl.id}</strong> · Kademe ${sl.tier} · <code>${escapeHtml(sl.file_path)}</code> · <span class="pill-badge">${escapeHtml(sl.state)}</span></span>
                        <span style="color:var(--text-secondary)">Canlı: ${formatBytes(sl.live_bytes)} · Ölü: ${formatBytes(sl.dead_bytes)} (%${sl.dead_ratio_pct})</span>
                    </div>
                    <div class="stacked-bar" style="height:8px;margin-bottom:2px">
                        <div class="stacked-live" style="width:${sLivePct}%"></div>
                        <div class="stacked-dead" style="width:${sDeadPct}%"></div>
                    </div>
                </div>
            `;
        }).join('');

        this.container.innerHTML = `
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-card-label inline-flex-gap">${icon('hardDrive', 14)}<span>Inode Tasarruf Oranı</span></div>
                    <div class="stat-card-value success">%${Number(s.inode_savings_pct || 0).toFixed(1)}</div>
                    <div class="stat-card-sub">Klasik tahmini ${s.classic_inodes_estimate || 0} inode yerine yalnızca <strong>${s.total_slabs || 0}</strong> .vpack dosyası</div>
                </div>
                <div class="stat-card">
                    <div class="stat-card-label inline-flex-gap">${icon('compress', 14)}<span>Akıllı GZIP Sıkıştırma Tasarrufu</span></div>
                    <div class="stat-card-value success">%${Number(u.compression_savings_pct || 0).toFixed(1)}</div>
                    <div class="stat-card-sub">Kazanılan alan: <strong>${formatBytes(u.compression_saved_bytes || 0)}</strong> (${u.compressed_chunks || 0}/${u.total_chunks || 0} parça)</div>
                </div>
                <div class="stat-card">
                    <div class="stat-card-label inline-flex-gap">${icon('vault', 14)}<span>Mantıksal / Fiziksel Veri</span></div>
                    <div class="stat-card-value accent">${formatBytes(u.stored_bytes || u.active_bytes || 0)}</div>
                    <div class="stat-card-sub">Orijinal: ${formatBytes(u.active_bytes || 0)} · ${u.active_files || 0} dosya · ${u.active_folders || 0} klasör</div>
                </div>
                <div class="stat-card">
                    <div class="stat-card-label inline-flex-gap">${icon('barChart', 14)}<span>Ölü Alan Oranı (Eşik %30)</span></div>
                    <div class="stat-card-value ${(s.dead_ratio_pct || 0) >= 30 ? 'warning' : ''}">%${Number(s.dead_ratio_pct || 0).toFixed(1)}</div>
                    <div class="stat-card-sub">K1/K2: ${s.tier1_slabs || 0} / ${s.tier2_slabs || 0} · Ölü: ${formatBytes(s.dead_bytes || 0)}</div>
                </div>
            </div>

            <div class="health-panel">
                <h3>Slab Doluluk ve Canlı / Ölü Alan Dağılımı</h3>
                <div class="stacked-bar">
                    <div class="stacked-live" style="width:${livePct}%"></div>
                    <div class="stacked-dead" style="width:${deadPct}%"></div>
                </div>
                <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:10px;font-size:12.5px;color:var(--text-secondary)">
                    <span class="inline-flex-gap"><span class="legend-dot live"></span>Canlı Veri: ${formatBytes(s.live_bytes || 0)} (%${livePct})</span>
                    <span class="inline-flex-gap"><span class="legend-dot dead"></span>Ölü Alan: ${formatBytes(s.dead_bytes || 0)} (%${deadPct})</span>
                    <span class="inline-flex-gap">${icon('shieldCheck', 14)}En Eski Bit-Rot Taraması: ${escapeHtml(s.oldest_scrub_at || 'Henüz taranmadı')}</span>
                </div>
            </div>

            <div class="health-panel">
                <h3>Aktif &amp; Mühürlü Konteynerler (.vpack Slab Grafiği)</h3>
                ${slabRowsHtml || '<div class="form-hint">Henüz oluşturulmuş fiziksel .vpack slab konteyneri yok.</div>'}
            </div>

            <div class="health-panel">
                <h3>Governor &amp; Sistem Metrikleri (system_metrics)</h3>
                <table class="kv-table">
                    <tbody>
                        ${metricRows || '<tr><td colspan="2" class="form-hint">Metrik kaydı bulunamadı.</td></tr>'}
                    </tbody>
                </table>
            </div>
        `;
    }

    _renderFolderCard(n) {
        const selected = this.selectedIds.has(n.id) ? 'selected' : '';
        return `
            <div class="node-card folder-card ${selected}" data-node-id="${escapeHtml(n.id)}" data-node-type="FOLDER" draggable="true">
                ${fileTypeIconHtml(n, 20, 'file-icon-badge')}
                <div class="node-meta-col">
                    <div class="node-title" title="${escapeHtml(n.meta.name)}">${escapeHtml(n.meta.name)}</div>
                    <div class="node-sub">
                        <span>Sanal Klasör</span>
                        ${n.expires_at ? `<span class="pill-badge ttl inline-flex-gap">${icon('clock', 11)}<span>${escapeHtml(formatRemainingTtl(n.expires_at))}</span></span>` : ''}
                    </div>
                </div>
                <button type="button" class="icon-btn-sm node-menu-trigger" data-ctx-id="${escapeHtml(n.id)}" aria-label="İşlemler">${icon('moreVertical', 16)}</button>
            </div>
        `;
    }

    _renderFileCard(n) {
        const selected = this.selectedIds.has(n.id) ? 'selected' : '';
        const thumbHtml = n.meta?.thumb_b64
            ? `<img src="${escapeHtml(n.meta.thumb_b64)}" alt="" loading="lazy">`
            : fileTypeIconHtml(n, 30, 'file-icon-badge lg');

        const badges = [];
        if (n.expires_at) badges.push(`<span class="pill-badge ttl inline-flex-gap">${icon('clock', 11)}<span>${escapeHtml(formatRemainingTtl(n.expires_at))}</span></span>`);
        if (n.share_count > 0) badges.push(`<span class="pill-badge shared inline-flex-gap">${icon('link', 11)}<span>${n.share_count}</span></span>`);

        return `
            <div class="node-card ${selected}" data-node-id="${escapeHtml(n.id)}" data-node-type="FILE" draggable="true">
                <div class="node-thumb">
                    ${thumbHtml}
                    ${badges.length ? `<div class="node-badges">${badges.join('')}</div>` : ''}
                </div>
                <div class="node-card-footer">
                    <div class="node-meta-col">
                        <div class="node-title" title="${escapeHtml(n.meta.name)}">${escapeHtml(n.meta.name)}</div>
                        <div class="node-sub">
                            <span>${formatBytes(n.total_size)}</span>
                            <span>·</span>
                            <span>${escapeHtml(formatShortDate(n.updated_at))}</span>
                        </div>
                    </div>
                    <button type="button" class="icon-btn-sm node-menu-trigger" data-ctx-id="${escapeHtml(n.id)}" aria-label="İşlemler">${icon('moreVertical', 16)}</button>
                </div>
            </div>
        `;
    }

    _renderListTable(items) {
        const rows = items.map((n) => {
            const selected = this.selectedIds.has(n.id) ? 'selected' : '';
            const visual = n.meta?.thumb_b64
                ? `<img class="list-thumb" src="${escapeHtml(n.meta.thumb_b64)}" alt="" loading="lazy">`
                : fileTypeIconHtml(n, 17, 'file-icon-badge sm');
            const badges = [
                n.expires_at ? `<span class="pill-badge ttl inline-flex-gap">${icon('clock', 11)}<span>${escapeHtml(formatRemainingTtl(n.expires_at))}</span></span>` : '',
                n.share_count > 0 ? `<span class="pill-badge shared inline-flex-gap">${icon('link', 11)}<span>${n.share_count}</span></span>` : '',
            ].join(' ');

            return `
                <tr class="list-row ${selected}" data-node-id="${escapeHtml(n.id)}" data-node-type="${escapeHtml(n.node_type)}" draggable="true">
                    <td>
                        <div class="list-name-cell">
                            ${visual}
                            <span class="node-title" title="${escapeHtml(n.meta.name)}">${escapeHtml(n.meta.name)}</span>
                            ${badges}
                        </div>
                    </td>
                    <td class="hide-mobile" style="color:var(--text-secondary)">${n.node_type === 'FOLDER' ? '—' : formatBytes(n.total_size)}</td>
                    <td class="hide-mobile" style="color:var(--text-muted)">${escapeHtml(formatShortDate(n.updated_at))}</td>
                    <td style="width:44px;text-align:right">
                        <button type="button" class="icon-btn-sm node-menu-trigger" data-ctx-id="${escapeHtml(n.id)}" aria-label="İşlemler">${icon('moreVertical', 16)}</button>
                    </td>
                </tr>
            `;
        }).join('');

        return `
            <table class="drive-list">
                <thead>
                    <tr>
                        <th>Ad</th>
                        <th class="hide-mobile">Boyut</th>
                        <th class="hide-mobile">Güncellenme</th>
                        <th></th>
                    </tr>
                </thead>
                <tbody>${rows}</tbody>
            </table>
        `;
    }

    _bindNodeElements() {
        const nodeMap = new Map(this._currentNodes.map((n) => [n.id, n]));
        const order = this._currentNodes.map((n) => n.id);

        this.container.querySelectorAll('[data-node-id]').forEach((el) => {
            const id = el.dataset.nodeId;
            const node = nodeMap.get(id);
            if (!node) return;

            el.addEventListener('click', (e) => {
                if (e.target.closest('[data-ctx-id]')) return;

                if (e.shiftKey && this._lastClickedId && order.includes(this._lastClickedId)) {
                    const a = order.indexOf(this._lastClickedId);
                    const b = order.indexOf(id);
                    const [start, end] = a < b ? [a, b] : [b, a];
                    for (let i = start; i <= end; i++) this.selectedIds.add(order[i]);
                } else if (e.ctrlKey || e.metaKey) {
                    if (this.selectedIds.has(id)) this.selectedIds.delete(id);
                    else this.selectedIds.add(id);
                } else {
                    this.selectedIds.clear();
                    this.selectedIds.add(id);
                }
                this._lastClickedId = id;
                this._syncSelectionUi();
            });

            el.addEventListener('dblclick', (e) => {
                if (e.target.closest('[data-ctx-id]')) return;
                if (this._currentView === 'trash') return;
                if (node.node_type === 'FOLDER') {
                    this.cb.onNavigateFolder?.(node.id);
                } else {
                    this.cb.onPreviewNode?.(node);
                }
            });

            el.addEventListener('contextmenu', (e) => {
                e.preventDefault();
                if (!this.selectedIds.has(id)) {
                    this.selectedIds.clear();
                    this.selectedIds.add(id);
                    this._syncSelectionUi();
                }
                this.showContextMenu(node, e.clientX, e.clientY);
            });

            el.addEventListener('dragstart', (e) => {
                const dragIds = this.selectedIds.has(id) ? Array.from(this.selectedIds) : [id];
                e.dataTransfer.setData('application/x-vaultx-nodes', JSON.stringify(dragIds));
                e.dataTransfer.effectAllowed = 'move';
            });

            if (node.node_type === 'FOLDER' && this._currentView !== 'trash') {
                el.addEventListener('dragover', (e) => {
                    if (!e.dataTransfer?.types?.includes('application/x-vaultx-nodes')) return;
                    e.preventDefault();
                    e.dataTransfer.dropEffect = 'move';
                    el.classList.add('drop-target');
                });
                el.addEventListener('dragleave', () => el.classList.remove('drop-target'));
                el.addEventListener('drop', (e) => {
                    if (!e.dataTransfer?.types?.includes('application/x-vaultx-nodes')) return;
                    e.preventDefault();
                    el.classList.remove('drop-target');
                    const ids = JSON.parse(e.dataTransfer.getData('application/x-vaultx-nodes') || '[]')
                        .filter((dragId) => dragId !== node.id);
                    if (ids.length > 0) {
                        this.cb.onMoveNodes?.(ids, node.id);
                    }
                });
            }
        });

        this.container.querySelectorAll('[data-ctx-id]').forEach((btn) => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                const node = nodeMap.get(btn.dataset.ctxId);
                if (!node) return;
                const rect = btn.getBoundingClientRect();
                this.showContextMenu(node, rect.left, rect.bottom + 4);
            });
        });
    }

    showContextMenu(node, x, y) {
        if (!this.contextMenuEl) return;

        const isTrash = this._currentView === 'trash' || node.state === 'TRASH';
        const items = [];

        if (isTrash) {
            items.push({ ico: 'undo', label: 'Geri Yükle', action: () => this.cb.onRestoreNodes?.([node.id]) });
            items.push({ sep: true });
            items.push({ ico: 'flame', label: 'Kalıcı Yok Et (Crypto-Shred)', danger: true, action: () => this.cb.onDestroyNodes?.([node.id]) });
        } else {
            if (node.node_type === 'FOLDER') {
                items.push({ ico: 'folderOpen', label: 'Klasörü Aç', action: () => this.cb.onNavigateFolder?.(node.id) });
            } else {
                items.push({ ico: 'eye', label: 'Önizle (Yerel Çözüm)', action: () => this.cb.onPreviewNode?.(node) });
                items.push({ ico: 'download', label: 'Şifre Çözerek İndir', action: () => this.cb.onDownloadNode?.(node) });
                items.push({ ico: 'link', label: 'Zero-Knowledge Paylaş', action: () => this.cb.onShareNode?.(node) });
            }
            items.push({ sep: true });
            items.push({ ico: 'edit', label: 'Yeniden Adlandır', action: () => this.cb.onRenameNode?.(node) });
            items.push({ ico: 'folder', label: 'Taşı', action: () => this.cb.onOpenMoveModal?.([node.id]) });
            items.push({ ico: 'clock', label: 'Zamanlayıcı (TTL)', action: () => this.cb.onSetTtl?.(node) });
            items.push({ sep: true });
            items.push({ ico: 'trash', label: 'Çöp Kutusuna Taşı', danger: true, action: () => this.cb.onTrashNodes?.([node.id]) });
        }

        this.contextMenuEl.innerHTML = items.map((item, i) => {
            if (item.sep) return '<div class="ctx-sep"></div>';
            return `<button type="button" class="ctx-item ${item.danger ? 'danger' : ''}" data-ctx-idx="${i}">${icon(item.ico, 15)}<span>${escapeHtml(item.label)}</span></button>`;
        }).join('');

        this.contextMenuEl.classList.remove('hidden');

        const rect = this.contextMenuEl.getBoundingClientRect();
        const left = Math.min(x, window.innerWidth - rect.width - 10);
        const top = Math.min(y, window.innerHeight - rect.height - 10);
        this.contextMenuEl.style.left = `${Math.max(8, left)}px`;
        this.contextMenuEl.style.top = `${Math.max(8, top)}px`;

        this.contextMenuEl.querySelectorAll('[data-ctx-idx]').forEach((btn) => {
            const item = items[Number(btn.dataset.ctxIdx)];
            btn.addEventListener('click', () => {
                this.hideContextMenu();
                item?.action?.();
            });
        });
    }

    _syncSelectionUi() {
        this.container?.querySelectorAll('[data-node-id]').forEach((el) => {
            el.classList.toggle('selected', this.selectedIds.has(el.dataset.nodeId));
        });

        const selectedNodes = this._currentNodes.filter((n) => this.selectedIds.has(n.id));
        this.cb.onSelectionChange?.(selectedNodes);

        if (!this.selectionBarEl || !this.selectionCountEl || !this.selectionActionsEl) return;

        const count = this.selectedIds.size;
        if (count === 0) {
            this.selectionBarEl.classList.add('hidden');
            return;
        }

        this.selectionBarEl.classList.remove('hidden');
        this.selectionCountEl.textContent = `${count} öğe seçildi`;
        const ids = Array.from(this.selectedIds);

        if (this._currentView === 'trash') {
            this.selectionActionsEl.innerHTML = `
                <button type="button" class="btn btn-secondary btn-sm" id="bulk-restore">${icon('undo', 14)}<span>Geri Yükle</span></button>
                <button type="button" class="btn btn-danger btn-sm" id="bulk-destroy">${icon('flame', 14)}<span>Kalıcı Yok Et</span></button>
            `;
            this.selectionActionsEl.querySelector('#bulk-restore')?.addEventListener('click', () => this.cb.onRestoreNodes?.(ids));
            this.selectionActionsEl.querySelector('#bulk-destroy')?.addEventListener('click', () => this.cb.onDestroyNodes?.(ids));
        } else {
            this.selectionActionsEl.innerHTML = `
                <button type="button" class="btn btn-secondary btn-sm" id="bulk-move">${icon('folder', 14)}<span>Taşı</span></button>
                <button type="button" class="btn btn-danger btn-sm" id="bulk-trash">${icon('trash', 14)}<span>Çöpe Taşı</span></button>
            `;
            this.selectionActionsEl.querySelector('#bulk-move')?.addEventListener('click', () => this.cb.onOpenMoveModal?.(ids));
            this.selectionActionsEl.querySelector('#bulk-trash')?.addEventListener('click', () => this.cb.onTrashNodes?.(ids));
        }
    }

    renderInspector(node) {
        const panel = document.getElementById('inspector-panel');
        const body = document.getElementById('inspector-body');
        if (!panel || !body) return;

        if (!node) {
            body.innerHTML = `
                <div class="empty-state" style="padding:36px 12px">
                    <div class="empty-icon-wrap">${icon('info', 28)}</div>
                    <div class="empty-title" style="font-size:14.5px">Öğe Seçilmedi</div>
                    <div class="empty-sub" style="font-size:12.5px">Şifreli ayrıntıları, etiketleri, notları ve kademe bilgisini görmek için bir dosya veya klasör seçin.</div>
                </div>
            `;
            return;
        }

        const isFile = node.node_type === 'FILE';
        const isTier2 = isFile && Number(node.total_size) >= 64 * 1024 * 1024;
        const tierLabel = !isFile ? '0 Inode Sanal Klasör' : (isTier2 ? 'Kademe 2 (Doğrudan 1 Inode)' : 'Kademe 1 (Paketli .vpack)');
        const hero = node.meta?.thumb_b64
            ? `<img src="${escapeHtml(node.meta.thumb_b64)}" alt="">`
            : fileTypeIconHtml(node, 36, 'file-icon-badge xl');
        const tagsStr = Array.isArray(node.meta?.tags) ? node.meta.tags.join(', ') : '';

        body.innerHTML = `
            <div class="inspector-hero">${hero}</div>
            <div class="inspector-name">${escapeHtml(node.meta?.name || 'İsimsiz')}</div>
            <div class="inspector-sub">${isFile ? `${formatBytes(node.total_size)} · ${escapeHtml(node.meta?.mime || 'binary')}` : 'Şifreli Sanal Klasör'}</div>

            ${node.state !== 'TRASH' ? `
                <div class="inspector-actions">
                    ${isFile
                        ? `<button type="button" class="btn btn-primary btn-sm" id="insp-preview">${icon('eye', 14)}<span>Önizle</span></button><button type="button" class="btn btn-secondary btn-sm" id="insp-download">${icon('download', 14)}<span>İndir</span></button>`
                        : `<button type="button" class="btn btn-primary btn-sm" id="insp-open" style="grid-column:span 2">${icon('folderOpen', 14)}<span>Klasörü Aç</span></button>`}
                    ${isFile ? `<button type="button" class="btn btn-secondary btn-sm" id="insp-share">${icon('link', 14)}<span>Paylaş</span></button>` : ''}
                    <button type="button" class="btn btn-secondary btn-sm" id="insp-ttl">${icon('clock', 14)}<span>TTL</span></button>
                </div>
            ` : ''}

            <div class="inspector-section">
                <div class="inspector-section-title">Kriptografi &amp; Depolama</div>
                <div class="meta-kv"><span>Şifreleme</span><span>AES-256-GCM + AAD</span></div>
                <div class="meta-kv"><span>Sıkıştırma</span><span>Akıllı GZIP (0-Bloat)</span></div>
                <div class="meta-kv"><span>Kademe</span><span>${escapeHtml(tierLabel)}</span></div>
                ${isFile ? `<div class="meta-kv"><span>Parça Sayısı</span><span>${Number(node.total_chunks || 0)} × 16 MB</span></div>` : ''}
                <div class="meta-kv"><span>Oluşturulma</span><span>${escapeHtml(formatShortDate(node.created_at))}</span></div>
                <div class="meta-kv"><span>Güncellenme</span><span>${escapeHtml(formatShortDate(node.updated_at))}</span></div>
                <div class="meta-kv"><span>TTL İmha</span><span>${node.expires_at ? escapeHtml(formatRemainingTtl(node.expires_at)) : 'Yok'}</span></div>
            </div>

            ${node.state === 'ACTIVE' ? `
                <div class="inspector-section">
                    <div class="inspector-section-title">Şifreli Etiketler &amp; Notlar (Zero-Knowledge)</div>
                    <form id="insp-meta-form">
                        <div class="form-group" style="margin-bottom:10px">
                            <label class="form-label" for="insp-tags">Etiketler (virgülle ayırın)</label>
                            <input id="insp-tags" class="form-input" type="text" placeholder="fatura, proje, önemli" value="${escapeHtml(tagsStr)}">
                        </div>
                        <div class="form-group" style="margin-bottom:10px">
                            <label class="form-label" for="insp-notes">Özel Notlar</label>
                            <textarea id="insp-notes" class="form-textarea" rows="3" placeholder="Yalnızca tarayıcınızda çözülen şifreli not...">${escapeHtml(node.meta?.notes || '')}</textarea>
                        </div>
                        <button type="submit" class="btn btn-secondary btn-sm btn-block" id="insp-save-meta">${icon('save', 14)}<span>Şifreli Meta Veriyi Kaydet</span></button>
                    </form>
                </div>
            ` : ''}
        `;

        body.querySelector('#insp-preview')?.addEventListener('click', () => this.cb.onPreviewNode?.(node));
        body.querySelector('#insp-download')?.addEventListener('click', () => this.cb.onDownloadNode?.(node));
        body.querySelector('#insp-open')?.addEventListener('click', () => this.cb.onNavigateFolder?.(node.id));
        body.querySelector('#insp-share')?.addEventListener('click', () => this.cb.onShareNode?.(node));
        body.querySelector('#insp-ttl')?.addEventListener('click', () => this.cb.onSetTtl?.(node));

        body.querySelector('#insp-meta-form')?.addEventListener('submit', async (e) => {
            e.preventDefault();
            const btn = body.querySelector('#insp-save-meta');
            btn.disabled = true;
            const rawTags = body.querySelector('#insp-tags').value;
            const tags = rawTags.split(',').map((t) => t.trim()).filter(Boolean).slice(0, 20);
            const notes = body.querySelector('#insp-notes').value.trim().slice(0, 4000);
            try {
                await this.cb.onUpdateNodeMeta?.(node, { tags, notes });
            } finally {
                btn.disabled = false;
            }
        });
    }

    _emptyStateHtml(view, searchQuery) {
        if (searchQuery) {
            return `
                <div class="empty-state">
                    <div class="empty-icon-wrap">${icon('search', 30)}</div>
                    <div class="empty-title">Eşleşen şifreli öğe bulunamadı</div>
                    <div class="empty-sub">"${escapeHtml(searchQuery)}" araması kasadaki tüm çözülmüş dosya adları ve etiketlerde tarandı.</div>
                </div>
            `;
        }
        if (view === 'trash') {
            return `
                <div class="empty-state">
                    <div class="empty-icon-wrap">${icon('trash', 30)}</div>
                    <div class="empty-title">Çöp kutusu boş</div>
                    <div class="empty-sub">Silinen dosyalar burada saklanır; kalıcı silmede anahtarlar Crypto-Shredding ile yok edilir.</div>
                </div>
            `;
        }
        if (view === 'expiring') {
            return `
                <div class="empty-state">
                    <div class="empty-icon-wrap">${icon('clock', 30)}</div>
                    <div class="empty-title">Zamanlayıcılı (TTL) öğe yok</div>
                    <div class="empty-sub">Herhangi bir dosyaya sağ tıklayıp "Zamanlayıcı (TTL)" atayarak otomatik imha süresi belirleyebilirsiniz.</div>
                </div>
            `;
        }
        if (view === 'shared') {
            return `
                <div class="empty-state">
                    <div class="empty-icon-wrap">${icon('link', 30)}</div>
                    <div class="empty-title">Aktif paylaşım yok</div>
                    <div class="empty-sub">Bir dosyaya sağ tıklayıp Zero-Knowledge paylaşım bağlantısı (<code>#ShareKey</code>) oluşturabilirsiniz.</div>
                </div>
            `;
        }
        return `
            <div class="empty-state">
                <div class="empty-icon-wrap">${icon('vault', 30)}</div>
                <div class="empty-title">Bu klasör henüz boş</div>
                <div class="empty-sub">Dosya veya klasörleri buraya sürükleyip bırakın. Tarayıcınız önce akıllı GZIP ile sıkıştırır, ardından AES-256-GCM + AAD ile şifreleyip 16 MB parçalar halinde kaydeder.</div>
                <button type="button" class="btn btn-primary" id="btn-empty-upload">${icon('upload', 15)}<span>İlk Dosyanızı Yükleyin</span></button>
            </div>
        `;
    }
}
