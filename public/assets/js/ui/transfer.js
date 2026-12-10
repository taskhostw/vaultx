/**
 * VaultX — Bottom-Right Google Drive-Style Collapsible Transfer Drawer
 * Crisp SVG icons + live speed, ETA, compression savings, pause/resume/cancel controls.
 */

import { icon } from './icons.js';

export function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
    let val = n / 1024;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
        val /= 1024;
        idx++;
    }
    return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

export function formatEta(seconds) {
    if (seconds === null || seconds === undefined || !Number.isFinite(seconds) || seconds < 0) {
        return '';
    }
    if (seconds < 60) return `${seconds} sn`;
    const m = Math.floor(seconds / 60);
    const s = seconds % 60;
    if (m < 60) return `${m} dk ${s} sn`;
    const h = Math.floor(m / 60);
    const remM = m % 60;
    return `${h} sa ${remM} dk`;
}

export function escapeHtml(str) {
    return String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

export class TransferDrawer {
    constructor(handlers) {
        this.handlers = handlers;
        this.drawerEl = document.getElementById('transfer-drawer');
        this.headerEl = document.getElementById('transfer-header');
        this.summaryEl = document.getElementById('transfer-summary');
        this.listEl = document.getElementById('transfer-list');
        this.toggleBtn = document.getElementById('btn-transfer-toggle');
        this.clearBtn = document.getElementById('btn-transfer-clear');
        this.closeBtn = document.getElementById('btn-transfer-close');

        /** @type {Map<string, any>} */
        this.tasks = new Map();
        this.collapsed = false;
        this.hiddenByUser = false;

        this._bindEvents();
    }

    _bindEvents() {
        this.headerEl?.addEventListener('click', (e) => {
            if (e.target.closest('button')) return;
            this.toggleCollapse();
        });

        this.toggleBtn?.addEventListener('click', () => this.toggleCollapse());

        this.clearBtn?.addEventListener('click', () => {
            for (const [id, t] of this.tasks.entries()) {
                if (['completed', 'cancelled', 'error'].includes(t.status)) {
                    this.tasks.delete(id);
                }
            }
            this.handlers.onClearFinished?.();
            this.render();
        });

        this.closeBtn?.addEventListener('click', () => {
            const hasActive = Array.from(this.tasks.values()).some((t) =>
                ['queued', 'hashing', 'uploading', 'completing', 'downloading'].includes(t.status)
            );
            if (hasActive) {
                this.collapsed = true;
                this.render();
            } else {
                this.hiddenByUser = true;
                this.tasks.clear();
                this.handlers.onClearFinished?.();
                this.render();
            }
        });

        this.listEl?.addEventListener('click', (e) => {
            const btn = e.target.closest('button[data-action]');
            if (!btn) return;
            const action = btn.dataset.action;
            const id = btn.dataset.id;
            const kind = btn.dataset.kind;
            if (!id) return;

            if (action === 'pause' && kind === 'upload') this.handlers.onPauseUpload?.(id);
            if (action === 'resume' && kind === 'upload') this.handlers.onResumeUpload?.(id);
            if (action === 'cancel') {
                if (kind === 'upload') this.handlers.onCancelUpload?.(id);
                else this.handlers.onCancelDownload?.(id);
            }
        });
    }

    toggleCollapse() {
        this.collapsed = !this.collapsed;
        this.render();
    }

    upsertTask(taskState) {
        this.hiddenByUser = false;
        this.tasks.set(taskState.id, { ...taskState });
        this.render();
    }

    render() {
        if (!this.drawerEl || !this.listEl || !this.summaryEl) return;

        if (this.tasks.size === 0 || this.hiddenByUser) {
            this.drawerEl.classList.add('hidden');
            return;
        }

        this.drawerEl.classList.remove('hidden');
        this.drawerEl.classList.toggle('collapsed', this.collapsed);
        if (this.toggleBtn) {
            this.toggleBtn.innerHTML = icon(this.collapsed ? 'chevronUp' : 'chevronDown', 14);
        }

        const list = Array.from(this.tasks.values()).reverse();
        const activeCount = list.filter((t) =>
            ['queued', 'hashing', 'uploading', 'completing', 'downloading'].includes(t.status)
        ).length;
        const doneCount = list.filter((t) => t.status === 'completed').length;

        if (activeCount > 0) {
            this.summaryEl.textContent = `${activeCount} aktarım sürüyor`;
        } else if (doneCount > 0) {
            this.summaryEl.textContent = `${doneCount} aktarım tamamlandı`;
        } else {
            this.summaryEl.textContent = `Aktarımlar (${list.length})`;
        }

        this.listEl.innerHTML = list.map((t) => this._renderRow(t)).join('');
    }

    _renderRow(t) {
        const dirIcon = icon(t.kind === 'upload' ? 'upload' : 'download', 14);
        const statusLabel = this._statusText(t);
        const speedText = t.speedBps > 0 ? `${formatBytes(t.speedBps)}/s` : '';
        const etaText = t.etaSeconds ? `· ${formatEta(t.etaSeconds)}` : '';

        const tags = [];
        if (t.kind === 'download' && t.mode) {
            tags.push(t.mode === 'fs-access' ? 'Disk Akışı' : t.mode === 'sw-stream' ? 'SW Akışı' : 'Bellek');
        }
        if (t.resumed) tags.push('Devam Edildi');
        if (t.kind === 'upload' && Number(t.savedBytes) > 0 && Number(t.transferredBytes) > 0) {
            const pctSaved = Math.round((t.savedBytes / t.transferredBytes) * 100);
            if (pctSaved >= 5) {
                tags.push(`-${pctSaved}% GZIP (${formatBytes(t.savedBytes)} tasarruf)`);
            }
        }
        const tagText = tags.join(' · ');

        const fillClass = t.status === 'completed'
            ? 'completed'
            : t.status === 'error'
                ? 'error'
                : t.status === 'paused'
                    ? 'paused'
                    : '';

        const controls = [];
        if (t.kind === 'upload' && ['uploading', 'queued', 'hashing'].includes(t.status)) {
            controls.push(`<button type="button" class="icon-btn-sm" data-action="pause" data-kind="upload" data-id="${escapeHtml(t.id)}" title="Duraklat">${icon('pause', 13)}</button>`);
        }
        if (t.kind === 'upload' && ['paused', 'error'].includes(t.status)) {
            controls.push(`<button type="button" class="icon-btn-sm" data-action="resume" data-kind="upload" data-id="${escapeHtml(t.id)}" title="Devam Et">${icon('play', 13)}</button>`);
        }
        if (!['completed', 'cancelled'].includes(t.status)) {
            controls.push(`<button type="button" class="icon-btn-sm" data-action="cancel" data-kind="${escapeHtml(t.kind)}" data-id="${escapeHtml(t.id)}" title="İptal Et">${icon('close', 13)}</button>`);
        }

        const pct = Math.max(0, Math.min(100, Number(t.percent) || 0));

        return `
            <div class="transfer-row">
                <div class="transfer-row-top">
                    <div class="transfer-name inline-flex-gap" title="${escapeHtml(t.name)}">${dirIcon} <span>${escapeHtml(t.name)}</span></div>
                    <div class="transfer-controls">${controls.join('')}</div>
                </div>
                <div class="transfer-progress-track">
                    <div class="transfer-progress-fill ${fillClass}" style="width: ${pct}%"></div>
                </div>
                <div class="transfer-meta">
                    <span>${escapeHtml(statusLabel)}${tagText ? ` · ${escapeHtml(tagText)}` : ''}</span>
                    <span>${escapeHtml(speedText)} ${escapeHtml(etaText)} ${t.totalBytes ? `(${pct}%)` : ''}</span>
                </div>
                ${t.error ? `<div class="form-hint" style="color:var(--danger);margin-top:4px">${escapeHtml(t.error)}</div>` : ''}
            </div>
        `;
    }

    _statusText(t) {
        switch (t.status) {
            case 'queued': return 'Kuyrukta';
            case 'hashing': return 'Parmak izi & şifreleme...';
            case 'uploading': return `${formatBytes(t.transferredBytes)} / ${formatBytes(t.totalBytes)}`;
            case 'completing': return 'Atomik doğrulama...';
            case 'downloading': return `Çözülüyor: ${formatBytes(t.transferredBytes)} / ${formatBytes(t.totalBytes)}`;
            case 'paused': return 'Duraklatıldı';
            case 'completed': return `Tamamlandı (${formatBytes(t.totalBytes)})`;
            case 'cancelled': return 'İptal edildi';
            case 'error': return 'Hata';
            default: return t.status;
        }
    }
}
