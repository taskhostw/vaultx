<?php

declare(strict_types=1);

/**
 * VaultX — Pro File Manager PWA Entry Point
 * Strictly CSP-compliant & 100% vector SVG iconography (zero emojis).
 */

if (!headers_sent()) {
    header('Content-Type: text/html; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Cross-Origin-Resource-Policy: same-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()');
    header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; media-src 'self' blob:; frame-src 'self' blob:; connect-src 'self'; worker-src 'self'; manifest-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'");
    $isHttps = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off')
        || (int) ($_SERVER['SERVER_PORT'] ?? 0) === 443
        || strtolower((string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https';
    if ($isHttps) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
}
?><!DOCTYPE html>
<html lang="tr" data-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <meta name="theme-color" content="#0f172a">
    <meta name="description" content="VaultX — Zero-Knowledge, Inode-Dostu &amp; ACID Kişisel Bulut Depolama">
    <title>VaultX — Zero-Knowledge Bulut Yöneticisi</title>
    <link rel="manifest" href="/manifest.json">
    <link rel="icon" type="image/svg+xml" href="/assets/img/icon.svg">
    <link rel="apple-touch-icon" href="/assets/img/icon.svg">
    <link rel="stylesheet" href="/assets/css/app.css">
</head>
<body>
    <!-- Public Zero-Knowledge Share View (/s/<token>#<ShareKey>) -->
    <div id="share-view" class="share-shell hidden"></div>

    <!-- Auth / 2FA / Vault Setup / Auto-Lock Gate Overlay -->
    <div id="auth-gate" class="auth-gate hidden" role="dialog" aria-modal="true" aria-labelledby="auth-title">
        <div class="auth-card">
            <div class="auth-brand">
                <img src="/assets/img/icon.svg" alt="VaultX" class="brand-logo" width="44" height="44">
                <div>
                    <h1 id="auth-title">VaultX</h1>
                    <p class="auth-subtitle" id="auth-subtitle">Zero-Knowledge Kişisel Bulut Kasası</p>
                </div>
            </div>
            <div id="auth-body"></div>
        </div>
    </div>

    <!-- Pro 3-Pane Desktop / Mobile File Manager Shell -->
    <div id="app-shell" class="app-shell hidden">
        <div id="sidebar-backdrop" class="sidebar-backdrop hidden"></div>

        <!-- Left Navigation Rail -->
        <aside id="sidebar" class="sidebar" aria-label="Ana menü">
            <div class="sidebar-header">
                <div class="sidebar-brand">
                    <img src="/assets/img/icon.svg" alt="VaultX" width="30" height="30">
                    <span class="brand-name">VaultX</span>
                    <span class="zk-pill" title="Uçtan Uca AES-256-GCM + AAD + GZIP + HMAC">ZK PRO</span>
                </div>
                <button type="button" id="btn-close-sidebar" class="icon-btn mobile-only" aria-label="Menüyü kapat">
                    <svg class="vx-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
                </button>
            </div>

            <div class="sidebar-actions">
                <div class="upload-split">
                    <button type="button" id="btn-upload-primary" class="btn btn-primary" style="flex:1">
                        <svg class="vx-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
                        <span>Dosya Yükle</span>
                    </button>
                    <button type="button" id="btn-upload-folder" class="btn btn-primary-soft" title="Tüm Klasör Ağacını Yükle" aria-label="Klasör Yükle">
                        <svg class="vx-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/><path d="M12 10v6"/><path d="m9 13 3-3 3 3"/></svg>
                    </button>
                </div>
                <button type="button" id="btn-new-folder" class="btn btn-secondary btn-block">
                    <svg class="vx-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 10v6"/><path d="M9 13h6"/><path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/></svg>
                    <span>Yeni Sanal Klasör</span>
                </button>
            </div>

            <nav class="sidebar-nav">
                <div class="nav-group-label">KASA</div>
                <button type="button" class="nav-item active" data-nav="drive">
                    <span class="nav-icon"><svg class="vx-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/><circle cx="12" cy="16" r="1"/></svg></span>
                    <span>Kasam</span>
                </button>
                <button type="button" class="nav-item" data-nav="shared">
                    <span class="nav-icon"><svg class="vx-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg></span>
                    <span>Paylaşılanlar</span>
                </button>
                <button type="button" class="nav-item" data-nav="expiring">
                    <span class="nav-icon"><svg class="vx-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg></span>
                    <span>Süreli Dosyalar</span>
                    <span class="nav-badge hidden" id="badge-expiring">0</span>
                </button>
                <button type="button" class="nav-item" data-nav="trash">
                    <span class="nav-icon"><svg class="vx-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg></span>
                    <span>Çöp Kutusu</span>
                    <span class="nav-badge hidden" id="badge-trash">0</span>
                </button>

                <div class="nav-divider"></div>
                <div class="nav-group-label">SİSTEM &amp; GÜVENLİK</div>
                <button type="button" class="nav-item" data-nav="stats">
                    <span class="nav-icon"><svg class="vx-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/></svg></span>
                    <span>Depolama &amp; Inode</span>
                </button>
                <button type="button" class="nav-item" id="btn-security-settings">
                    <span class="nav-icon"><svg class="vx-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg></span>
                    <span>Güvenlik &amp; Authy 2FA</span>
                    <span class="status-dot off" id="totp-status-dot" title="2FA Durumu"></span>
                </button>
            </nav>

            <!-- Compact Live Storage, Compression & Inode Efficiency Card -->
            <div class="sidebar-storage" id="sidebar-storage">
                <div class="storage-row">
                    <span class="storage-label">Kasa Kullanımı</span>
                    <span class="storage-value" id="stat-used-bytes">0 B</span>
                </div>
                <div class="storage-bar">
                    <div class="storage-bar-fill" id="stat-live-bar" style="width: 0%"></div>
                </div>
                <div class="storage-meta">
                    <span>Inode: <strong id="stat-inode-savings">%0</strong></span>
                    <span>Sıkıştırma: <strong id="stat-compress-savings">%0</strong></span>
                    <span id="stat-slab-summary">0 slab</span>
                </div>
            </div>

            <div class="sidebar-footer">
                <div class="user-chip">
                    <div class="user-avatar" id="user-avatar">V</div>
                    <div class="user-info">
                        <div class="user-name" id="user-name">-</div>
                        <div class="user-status" id="lock-countdown">Kasa Açık</div>
                    </div>
                </div>
                <div class="footer-btns">
                    <button type="button" id="btn-lock-vault" class="icon-btn" title="Kasayı Kilitle (Ctrl+L)" aria-label="Kasayı kilitle">
                        <svg class="vx-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
                    </button>
                    <button type="button" id="btn-logout" class="icon-btn" title="Çıkış Yap" aria-label="Çıkış yap">
                        <svg class="vx-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>
                    </button>
                </div>
            </div>
        </aside>

        <!-- Center Workspace Column -->
        <div class="main-column">
            <!-- Top App Bar -->
            <header class="topbar">
                <div class="topbar-left">
                    <button type="button" id="btn-open-sidebar" class="icon-btn mobile-only" aria-label="Menüyü aç">
                        <svg class="vx-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="20" y2="18"/></svg>
                    </button>
                    <div class="search-box">
                        <span class="search-icon">
                            <svg class="vx-icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
                        </span>
                        <input
                            type="search"
                            id="search-input"
                            placeholder="Kasada anlık ara (0 ms — ad, not, etiket)..."
                            autocomplete="off"
                            spellcheck="false"
                        >
                        <kbd class="kbd-hint hide-mobile" id="btn-open-cmd" title="Komut Paleti (Ctrl+K)">Ctrl K</kbd>
                        <button type="button" id="btn-clear-search" class="search-clear hidden" aria-label="Aramayı temizle">
                            <svg class="vx-icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
                        </button>
                    </div>
                </div>
                <div class="topbar-right">
                    <select id="sort-select" class="toolbar-select hide-mobile" aria-label="Sıralama">
                        <option value="name_asc">Ad (A → Z)</option>
                        <option value="date_desc" selected>Tarih (Yeni)</option>
                        <option value="size_desc">Boyut (Büyük)</option>
                    </select>
                    <div class="segmented-control" role="group" aria-label="Görünüm">
                        <button type="button" id="btn-view-grid" class="seg-btn active" title="Izgara Görünümü" aria-label="Izgara Görünümü">
                            <svg class="vx-icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>
                        </button>
                        <button type="button" id="btn-view-list" class="seg-btn" title="Liste Görünümü" aria-label="Liste Görünümü">
                            <svg class="vx-icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>
                        </button>
                    </div>
                    <button type="button" id="btn-toggle-inspector" class="icon-btn" title="Ayrıntılar Paneli" aria-label="Ayrıntılar paneli">
                        <svg class="vx-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>
                    </button>
                    <button type="button" id="btn-refresh" class="icon-btn" title="Yenile" aria-label="Yenile">
                        <svg class="vx-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/></svg>
                    </button>
                    <button type="button" id="btn-theme-toggle" class="icon-btn" title="Tema Değiştir" aria-label="Tema değiştir">
                        <svg class="vx-icon" width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>
                    </button>
                </div>
            </header>

            <!-- Breadcrumbs & Filter Pills Bar -->
            <div class="subbar">
                <nav id="breadcrumbs" class="breadcrumbs" aria-label="Klasör yolu"></nav>
                <div class="subbar-right">
                    <div class="filter-pills hide-mobile" id="type-filter-pills" role="group" aria-label="Tür filtresi">
                        <button type="button" class="filter-pill active" data-filter="all">Tümü</button>
                        <button type="button" class="filter-pill" data-filter="image">Görsel</button>
                        <button type="button" class="filter-pill" data-filter="video">Video</button>
                        <button type="button" class="filter-pill" data-filter="doc">Belge</button>
                        <button type="button" class="filter-pill" data-filter="archive">Arşiv</button>
                    </div>
                    <div id="subbar-actions" class="subbar-actions"></div>
                </div>
            </div>

            <!-- Multi-Select Action Bar -->
            <div id="selection-bar" class="selection-bar hidden">
                <div class="selection-left">
                    <button type="button" id="btn-clear-selection" class="icon-btn" title="Seçimi temizle" aria-label="Seçimi temizle">
                        <svg class="vx-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
                    </button>
                    <span id="selection-count">0 öğe seçildi</span>
                </div>
                <div class="selection-right" id="selection-actions"></div>
            </div>

            <!-- Workspace Split: Canvas + Collapsible Right Inspector -->
            <div class="workspace-split">
                <main id="workspace-canvas" class="workspace-canvas" tabindex="0">
                    <div id="drop-overlay" class="drop-overlay hidden">
                        <div class="drop-overlay-inner">
                            <div class="drop-icon">
                                <svg class="vx-icon" width="52" height="52" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/><path d="M12 10v6"/><path d="m9 13 3-3 3 3"/></svg>
                            </div>
                            <div class="drop-title">Dosya veya Klasörleri Şifreleyip Yüklemek İçin Bırakın</div>
                            <div class="drop-sub">Akıllı GZIP sıkıştırma + AES-256-GCM + AAD ile tarayıcınızda şifrelenip 16 MB parçalar halinde aktarılır</div>
                        </div>
                    </div>
                    <div id="drive-container" class="drive-container"></div>
                </main>

                <!-- Right Details / Metadata Inspector Drawer -->
                <aside id="inspector-panel" class="inspector-panel hidden" aria-label="Öğe ayrıntıları">
                    <div class="inspector-header">
                        <span class="inspector-heading">Ayrıntılar</span>
                        <button type="button" id="btn-close-inspector" class="icon-btn-sm" aria-label="Paneli kapat">
                            <svg class="vx-icon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
                        </button>
                    </div>
                    <div id="inspector-body" class="inspector-body"></div>
                </aside>
            </div>
        </div>
    </div>

    <!-- Command Palette (Ctrl+K / Cmd+K) -->
    <div id="command-palette" class="cmd-overlay hidden" role="dialog" aria-modal="true" aria-label="Komut Paleti">
        <div class="cmd-box">
            <div class="cmd-input-row">
                <svg class="vx-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="color:var(--accent)"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>
                <input type="text" id="cmd-input" placeholder="Dosya ara veya komut çalıştır (Yükle, Yeni Klasör, 2FA, Kasa Kilitle)..." autocomplete="off">
                <kbd class="kbd-hint">ESC</kbd>
            </div>
            <div id="cmd-results" class="cmd-results"></div>
        </div>
    </div>

    <!-- Hidden Native Inputs: Multi-File & Recursive Folder Picker -->
    <input type="file" id="hidden-file-input" multiple class="hidden">
    <input type="file" id="hidden-folder-input" webkitdirectory directory multiple class="hidden">

    <!-- Right-Click Context Menu -->
    <div id="context-menu" class="context-menu hidden" role="menu"></div>

    <!-- Dynamic Modal Container -->
    <div id="modal-root" class="modal-root hidden" role="dialog" aria-modal="true"></div>

    <!-- Bottom-Right Google Drive Style Collapsible Transfer Drawer -->
    <section id="transfer-drawer" class="transfer-drawer hidden" aria-label="Transfer yöneticisi">
        <header class="transfer-header" id="transfer-header">
            <div class="transfer-title-wrap">
                <span id="transfer-summary">Aktarımlar</span>
            </div>
            <div class="transfer-header-actions">
                <button type="button" id="btn-transfer-clear" class="icon-btn-sm" title="Tamamlananları temizle" aria-label="Tamamlananları temizle">
                    <svg class="vx-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
                </button>
                <button type="button" id="btn-transfer-toggle" class="icon-btn-sm" title="Küçült / Genişlet" aria-label="Küçült veya genişlet">
                    <svg class="vx-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>
                </button>
                <button type="button" id="btn-transfer-close" class="icon-btn-sm" title="Kapat" aria-label="Kapat">
                    <svg class="vx-icon" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
                </button>
            </div>
        </header>
        <div id="transfer-list" class="transfer-list"></div>
    </section>

    <!-- Toast Notifications -->
    <div id="toast-container" class="toast-container" aria-live="polite"></div>

    <script type="module" src="/assets/js/app.js"></script>
</body>
</html>
