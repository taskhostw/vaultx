# VaultX — Zero-Knowledge, Inode-Dostu & ACID Kişisel Bulut Depolama Sistemi
> Bu doküman, üretim kalitesinde bir kişisel bulut depolama ve şifreli kasa uygulamasının (**VaultX**) teknik şartnamesidir. Geliştirme fazlar halinde yürütülmüştür.

---

## 1. Sistem Vizyonu ve Temel Kısıtlar

VaultX; Google Drive deneyimini (klasörleme, sürükle-bırak, önizleme, paylaşım, arama, mobil uyumlu PWA) **%100 Zero-Knowledge (Sıfır Bilgi)** güvenliği ve **veritabanı seviyesinde ACID bütünlüğü** ile birleştiren, 60 GB+ tekil dosyaları dahi RAM şişirmeden yönetebilen bir depolama platformudur.

### 1.1. Hedef Çalışma Ortamı ve Donanım Profili
* **Backend:** PHP 8.3+ (Saf, modern, strict types, sıfır ağır framework / sıfır `vendor` şişkinliği; yalnızca standart PDO, OpenSSL/Hash eklentileri).
* **Veritabanı:** MySQL 8.0+ / MariaDB 10.6+ (InnoDB motoru, `utf8mb4_unicode_ci`, 64-bit `BIGINT UNSIGNED` zorunlu).
* **Frontend:** Modern Vanilla JS (ES Modules) veya hafif sıfır-build/minimal yapı, Tailwind CSS (veya temiz CSS Variables), PWA (Service Worker + Manifest) desteği.
* **Depolama Ortamı:** Harici/Dahili HDD (Mini PC, Storage VPS veya hibrit sunucu) üzerinde 64-bit Linux (`ext4`/`XFS`).
* **Kaynak Disiplini (Kritik):**
  * **Sunucu PHP RAM Tüketimi:** Dosya 60 GB olsa dahi her istekte **< 16 MB** sabit kalmalıdır (64 KB akış tamponlarıyla I/O).
  * **Tarayıcı RAM Tüketimi:** 60 GB yükleme/indirme sırasında dahi **< 100 MB** civarında sabit kalmalıdır.
  * **Inode Tasarrufu:** Klasik yapıya göre **%70 – %99.5 inode tasarrufu** sağlanmalıdır (Sanal klasörler: `0 inode`).
  * **Eşzamanlılık:** Paylaşımlı/düşük çekirdekli sistemleri boğmamak için istemci tarafı varsayılan eşzamanlı parça yükleme sayısı `concurrency = 2` olmalıdır.

---

## 2. Çekirdek Depolama Mimarisi: İki Kademeli Packfile (`.vpack`)

### 2.1. Kademe Ayrımı (Tiering)
1. **Kademe 1 — Paketli Slab'lar (`tier = 1`, Dosya Boyutu < 64 MB):**
   * Fotoğraflar, belgeler, küçük videolar ve arşivler **256 MB – 512 MB** tavan boyutlu aktif `.vpack` konteyner dosyalarının sonuna ardışık (`append-only`) yazılır.
   * Tavan boyuta ulaşan slab `SEALED` durumuna geçer ve yeni bir `ACTIVE` slab açılır.
2. **Kademe 2 — Doğrudan Konteynerler (`tier = 2`, Dosya Boyutu >= 64 MB):**
   * Büyük videolar, yedekler ve 60 GB+ arşivler kendi özel `.vpack` konteynerine parçalı (16 MB bloklar halinde) yazılır (`1 dosya = 1 inode`).
   * Silindiğinde sıkıştırma (compaction) beklemeden anında $O(1)$ `unlink()` ile diskten düşülür.

### 2.2. İkili (Binary) Çerçeve Formatı (Frame Spec)
Her şifreli parça `.vpack` dosyasına aşağıdaki ikili çerçeve formatında yazılır. Sunucu şifreleme anahtarını bilmediği için disk yüzeyindeki sessiz bozulmaları (*bit-rot*) dış `CRC32C` ile anahtarsız doğrulayabilir:

```text
+------------+-----------+----------+------------+----------+-------------------+------------+----------+
| Magic (4B) | Flags(1B) | Len (4B) | Chunk UUID | IV/Nonce | Encrypted Payload | GCM Tag    | CRC32C   |
| "VPK1"     | 0x01      | uint32BE | (16B raw)  | (12B)    | (N Bytes)         | (16B)      | (4B)     |
+------------+-----------+----------+------------+----------+-------------------+------------+----------+
```
* **Toplam Başlık + Kuyruk Ek Yükü:** `4 + 1 + 4 + 16 + 12 + 16 + 4 = 57 Byte` (ihmal edilebilir).
* **Okuma Performansı ($O(1)$):** Sunucu ZIP gibi arşivi açmaz; InnoDB'den `slab_id`, `byte_offset` ve `byte_length` bilgisini okuyup `fseek()` ile doğrudan ilgili bayta zıplar ve 64 KB tamponlarla HTTP akışı başlatır.

---

## 3. Zero-Knowledge Kriptografi ve Paylaşım Protokolü

### 3.1. Zarf Şifreleme (Envelope Encryption)
* **KEK (Key Encryption Key / Master Key):** Kullanıcının kasa parolasından tarayıcıda Web Crypto API ile `PBKDF2-SHA256` (en az `600,000` iterasyon + kullanıcıya özel 32-byte `kdf_salt`) kullanılarak türetilir. **Asla sunucuya gönderilmez, `localStorage`'a yazılmaz; yalnızca RAM'de (`CryptoKey` nesnesi olarak) tutulur.**
* **DEK (Data Encryption Key):** Her dosya için tarayıcıda rastgele 256-bit `AES-GCM` anahtarı üretilir.
  * Dosyanın her 16 MB'lık parçası bu `DEK` ve benzersiz 12-byte `IV` ile şifrelenir (bu sayede tekil AES-GCM 64 GB blok sınırına takılınmaz).
  * Dosya meta verisi (`{ name, mime, size, thumb_b64, notes, tags }`) aynı `DEK` ile şifrelenip `enc_meta` sütununa yazılır.
  * `DEK`, `KEK` ile sarılarak (`AES-KW` veya `AES-GCM`) `wrapped_dek` olarak veritabanında saklanır.

### 3.2. Zero-Knowledge Paylaşım (URL Fragment)
* Paylaşım oluşturulduğunda tarayıcı ilgili dosyanın `DEK`'ini açar, rastgele 256-bit `ShareKey` üretir, `DEK`'i `ShareKey` ile sarıp (`wrapped_dek_share`) sunucudaki `shares` tablosuna gönderir.
* Oluşan link: `https://domain.com/s/<share_token>#<Base64Url(ShareKey)>`
* `#` sonrası (URL Fragment) HTTP isteğiyle sunucuya **asla gitmez**. Alıcı tarayıcısı şifreli akışı indirir ve `#` içindeki anahtarla yerel bellekte çözer.

### 3.3. Zamanlayıcı (TTL) ve Kriptografik İmha (Crypto-Shredding)
* Her dosya ve paylaşım kaydına `expires_at` ve/veya `max_reads` atanabilir.
* Süre dolduğunda tüm sorgular anında erişimi reddeder.
* Temizleyici ilk adımda `wrapped_dek` ve `wrapped_dek_share` sütunlarını `NULL` / rastgele baytlarla üzerine yazarak siler (**Crypto-Shredding**). Anahtar yok edildiği an fiziksel bloklar geri döndürülemez olur; ardından disk alanı geri kazanılır.

---

## 4. Veritabanı Şeması (MySQL 8.0 InnoDB — ACID)

```sql
CREATE TABLE users (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) NOT NULL UNIQUE,
  auth_hash VARCHAR(255) NOT NULL,           -- Argon2id (yalnızca giriş için; KEK'ten bağımsız)
  kdf_salt VARBINARY(32) NOT NULL,           -- İstemci KEK türetme tuzu
  kdf_iterations INT UNSIGNED NOT NULL DEFAULT 600000,
  key_check_enc VARBINARY(128) NOT NULL,     -- KEK doğrulama belirteci (istemci kontrolü)
  key_check_iv BINARY(12) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE slabs (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  tier TINYINT UNSIGNED NOT NULL,            -- 1: Packed (256-512MB), 2: Direct Large (>=64MB)
  file_path VARCHAR(255) NOT NULL UNIQUE,
  write_cursor BIGINT UNSIGNED NOT NULL DEFAULT 16,
  live_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
  dead_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
  state ENUM('ACTIVE','SEALED','COMPACTING','RETIRED') NOT NULL DEFAULT 'ACTIVE',
  last_scrubbed_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_tier_state (tier, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE nodes (
  id BINARY(16) PRIMARY KEY,                 -- UUIDv7 / UUIDv4 raw
  user_id INT UNSIGNED NOT NULL,
  parent_id BINARY(16) NULL,                 -- NULL = Kök Dizin (0 inode sanal klasörleme)
  node_type ENUM('FOLDER','FILE') NOT NULL,
  file_fingerprint CHAR(64) NULL,            -- Resume için SHA-256(size + head + tail)
  total_size BIGINT UNSIGNED NOT NULL DEFAULT 0,
  total_chunks INT UNSIGNED NOT NULL DEFAULT 0,
  enc_meta MEDIUMBLOB NOT NULL,              -- AES-GCM şifreli JSON (ad, mime, küçük önizleme)
  meta_iv BINARY(12) NOT NULL,
  wrapped_dek VARBINARY(128) NULL,           -- KEK ile sarılmış DEK
  state ENUM('UPLOADING','ACTIVE','TRASH','EXPIRED','DELETED') NOT NULL DEFAULT 'UPLOADING',
  expires_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_tree (user_id, parent_id, state),
  INDEX idx_resume (user_id, file_fingerprint, state),
  INDEX idx_expiry (state, expires_at),
  FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE chunks (
  id BINARY(16) PRIMARY KEY,
  node_id BINARY(16) NOT NULL,
  chunk_index INT UNSIGNED NOT NULL,
  slab_id INT UNSIGNED NOT NULL,
  byte_offset BIGINT UNSIGNED NOT NULL,
  byte_length INT UNSIGNED NOT NULL,
  plain_length INT UNSIGNED NOT NULL,
  iv BINARY(12) NOT NULL,
  frame_crc32 INT UNSIGNED NOT NULL,
  state ENUM('PENDING','COMMITTED','DEAD') NOT NULL DEFAULT 'PENDING',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_node_chunk (node_id, chunk_index),
  INDEX idx_slab_state (slab_id, state),
  INDEX idx_pending_cleanup (state, created_at),
  FOREIGN KEY (node_id) REFERENCES nodes(id),
  FOREIGN KEY (slab_id) REFERENCES slabs(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE shares (
  token CHAR(32) PRIMARY KEY,
  node_id BINARY(16) NOT NULL,
  wrapped_dek_share VARBINARY(128) NOT NULL,
  max_reads INT UNSIGNED NULL,
  read_count INT UNSIGNED NOT NULL DEFAULT 0,
  expires_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_share_expiry (expires_at),
  FOREIGN KEY (node_id) REFERENCES nodes(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE system_metrics (
  metric_key VARCHAR(64) PRIMARY KEY,
  metric_value VARCHAR(255) NOT NULL,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

---

## 5. İki Fazlı Yazma (Two-Phase Append-Commit) & 60 GB+ Akış Protokolü

### 5.1. Yükleme ve İdempotent Resume (60 GB+)
1. **Parmak İzi & Başlatma (`POST /api/upload/init`):** İstemci dosyanın `size` + ilk 64 KB + son 64 KB verisinden `file_fingerprint` üretir. Sunucuda `state = 'UPLOADING'` eşleşmesi varsa mevcut `node_id` ve `COMMITTED` olmuş `chunk_index` listesi döner; kullanıcı 58. GB'ta kopsa bile kaldığı parçadan devam eder.
2. **Faz 1 — Ofset Rezervasyonu (SQL TX 1, < 2 ms):** `PUT /api/upload/chunk` isteği geldiğinde InnoDB transaction başlatılır, uygun `ACTIVE` slab `SELECT ... FOR UPDATE` ile kilitlenir, `write_cursor` rezerve edilip ileri alınır, `chunks` tablosuna `PENDING` satırı yazılır ve **hemen `COMMIT`** edilir.
3. **Faz 2 — Akışlı Disk Yazımı (Kilitsiz, < 16 MB RAM):** `php://input` 64 KB tamponlarla doğrudan rezerve `byte_offset` adresine yazılır ve eşzamanlı `CRC32C` hesaplanır.
4. **Faz 3 — Atomik Onay (SQL TX 2, < 2 ms):** `chunks.state = 'COMMITTED'` yapılır, `slabs.live_bytes` artırılır.
5. **Tamamlama (`POST /api/upload/complete`):** Tüm `0..total_chunks-1` parçalarının `COMMITTED` olduğu doğrulanır ve `nodes.state = 'ACTIVE'` yapılır.

### 5.2. 60 GB+ Akışlı İndirme ve Şifre Çözme
* **Küçük/Orta Dosyalar (< 256 MB) & Önizleme:** Parçalar sırayla çözülüp `Blob` + `URL.createObjectURL` ile tarayıcıda anında önizlenir (Görsel, PDF, Metin, Ses/Video).
* **Büyük Dosyalar (>= 256 MB — 60 GB+):** Tarayıcı RAM'ini patlatmamak için **File System Access API** (`window.showSaveFilePicker()` -> `FileSystemWritableFileStream`) kullanılır. Her 16 MB parça sunucudan çekilir, Web Crypto ile çözülür, doğrudan kullanıcının diskine yazılır ve bellekten serbest bırakılır. (Desteklemeyen tarayıcılar için Service Worker / StreamSaver fallback'i eklenir.)

---

## 6. Dinamik İnaktif Optimizasyon Motoru (Governor Cron)

`bin/governor.php` betiği cron ile her 15 dakikada bir tetiklenir ve **4 Emniyet Kapısı** ile çalışır:
1. **İnaktiflik Kapısı:** `system_metrics` içindeki `last_api_activity` son 15 dakika içindeyse veya aktif yükleme varsa betik **anında çıkar**.
2. **Sistem Yükü ve Bellek Kapısı:** `/proc/loadavg` 1 dakikalık ortalama eşiği aşıyorsa veya PHP `memory_get_usage(true) > 32 MB` ise işlemi erteler.
3. **Mikro-Paket Bütçesi:** Tek çalışmada en fazla **20 saniye** çalışma süresi veya **64 MB** veri taşıma bütçesi kullanılır.
4. **Görev Öncelik Sırası:**
   * **A) TTL & Crypto-Shredding:** Süresi dolmuş `nodes` ve `shares` kayıtlarının `wrapped_dek` değerlerini yok et, `chunks` kayıtlarını `DEAD` işaretle, Kademe 2 (`tier = 2`) dosyalarını anında `unlink()` ile sil.
   * **B) Yetim Temizliği:** 2 saatten uzun süre `PENDING` kalan yarım parça rezervasyonlarını `DEAD` yap.
   * **C) Kaldığı Yerden Devam Eden Copy-on-Write Sıkıştırma:** `dead_bytes / (live_bytes + dead_bytes) >= 0.30` olan `SEALED` Kademe 1 slab'larındaki canlı (`COMMITTED`) çerçeveleri 64 KB tamponlarla yeni slab'a kopyala, `CRC32C` doğrula, 10–20 çerçevede bir atomik SQL güncellemesi yap. Eski slab'da `live_bytes == 0` olduğunda `unlink()` ile diskten sil.
   * **D) Bit-Rot Taraması (Scrubbing):** Kalan bütçe varsa en uzun süredir taranmamış slab'ların `CRC32C` bütünlüğünü kontrol et.

---

## 7. Klasör ve Proje Yapısı

```text
vaultx/
├── public/                     # Web Kök Dizini (Document Root)
│   ├── .htaccess               # HTTPS zorlama, güvenlik başlıkları, API yönlendirme
│   ├── index.php               # SPA Giriş Noktası
│   ├── manifest.json           # PWA Manifest
│   ├── sw.js                   # Service Worker (App kabuğu + offline cache)
│   ├── api/
│   │   └── index.php           # Tekil API Front Controller
│   └── assets/
│       ├── css/
│       │   └── app.css         # Responsive Google Drive benzeri tasarım (Dark/Light)
│       └── js/
│           ├── app.js          # Ana durum yönetimi ve yönlendirici
│           ├── crypto.js       # Web Crypto API (KEK, DEK, AES-GCM, ShareKey)
│           ├── uploader.js     # 16MB Chunked Upload + Concurrency(2) + Resume
│           ├── downloader.js   # Streaming Decrypt (File System Access API + Preview)
│           └── ui/
│               ├── drive.js    # Grid/List görünüm, Breadcrumbs, Context Menu, Drag&Drop
│               ├── modal.js    # Önizleme, Paylaşım (TTL/Link), Kasa Kilidi modalları
│               └── transfer.js # Sağ alt Google Drive tarzı yükleme/indirme çekmecesi
├── src/                        # Web erişimine tamamen kapalı PHP çekirdeği
│   ├── Config/
│   │   └── Env.php             # .env okuyucu ve sabitler
│   ├── Database/
│   │   └── Connection.php      # PDO MySQL 8.0 Singleton + Transaction yardımcıları
│   ├── Security/
│   │   ├── Auth.php            # Oturum (HttpOnly, Secure, SameSite=Strict) + Rate Limit
│   │   └── Csrf.php            # CSRF token koruması
│   ├── Storage/
│   │   ├── FrameCodec.php      # Binary "VPK1" başlık/kuyruk ve CRC32C motoru
│   │   ├── SlabManager.php     # İki fazlı ofset rezervasyonu ve 64KB streaming I/O
│   │   └── Governor.php        # İnaktif optimizasyon, compaction ve crypto-shredding
│   └── Controllers/
│       ├── AuthController.php
│       ├── NodeController.php  # Klasör/Dosya listeleme, taşıma, çöp kutusu, TTL
│       ├── UploadController.php
│       ├── DownloadController.php
│       └── ShareController.php
├── storage/                    # Web erişimine .htaccess ile %100 KAPALI depolama alanı
│   ├── .htaccess               # Require all denied
│   ├── slabs/                  # Fiziksel .vpack dosyaları
│   └── logs/                   # Minimal yapılandırılmış hata/governor logları
├── bin/
│   ├── install.php             # Kurulum, SQL migration ve ilk kullanıcı oluşturucu
│   └── governor.php            # Cron giriş noktası (CLI)
└── .env.example                # DB, depolama yolu ve limit ayarları
```

---

## 8. Google Drive Benzeri Arayüz (UX/UI) Gereksinimleri

* **App-Like PWA Deneyimi:** Mobil, tablet ve masaüstünde tam responsive; sol açılır menü (Kasam, Paylaşılanlar, Süreli Dosyalar, Çöp Kutusu, Depolama & Inode İstatistikleri).
* **Dosya Yönetimi:** Grid ve Liste görünümü geçişi, Breadcrumb (yol haritası) navigasyonu, sürükle-bırak dosya yükleme ve klasörler arası sürükle-bırak taşıma, sağ tık (Context Menu) ve çoklu seçim.
* **İstemci İçi Arama:** Şifreli meta veriler RAM'de çözüldüğü için dosya adı, uzantı ve etiketlerde anlık (0 ms) yerel arama.
* **Transfer Yöneticisi:** Sağ alt köşede katlanabilir Google Drive tarzı yükleme/indirme paneli (hız göstergesi, kalan süre, duraklat/devam et, iptal).
* **Zengin Önizleme:** Görseller, PDF, metin/kod dosyaları, ses ve videolar için kasa içi şifre çözümlü lightbox önizleyici.
* **Güvenlik Kilidi:** Belirli bir süre hareketsizlikte (örneğin 15 dk) RAM'deki `KEK` anahtarını otomatik temizleyip kasa kilit ekranına düşme.

---

## 9. Faz Faz Uygulama Planı

> Her faz, bir sonrakine geçmeden önce çalışan kod ve doğrulama adımlarıyla tamamlanır.

### FAZ 1: Altyapı, Veritabanı Şeması ve Güvenlik Çekirdeği
* Proje dizin yapısını, `.env.example`, `.htaccess` güvenlik kurallarını ve `bin/install.php` kurulum betiğini oluştur.
* `Connection.php`, `Auth.php` (Argon2id + Rate Limiting + Güvenli Session), `Csrf.php` ve `AuthController.php` kodlarını yaz.
* `system_metrics` aktivite takip mekanizmasını API girişine bağla.

### FAZ 2: İki Kademeli Packfile Motoru ve ACID Depolama API'si
* `FrameCodec.php` (VPK1 ikili çerçeve + CRC32C) ve `SlabManager.php` (İki fazlı ofset rezervasyonu + 64 KB akışlı yazma/okuma) sınıflarını yaz.
* `UploadController.php` (`init`, `chunk`, `complete`, `resume`), `DownloadController.php` ($O(1)$ `fseek` + HTTP Range akışı) ve `NodeController.php` (sanal klasörler, taşıma, TTL, çöp kutusu) uç noktalarını tamamla.

### FAZ 3: İstemci Tarafı Kriptografi ve 60 GB+ Transfer Motoru
* `crypto.js`: PBKDF2-SHA256 KEK türetme, `key_check` doğrulama, dosya başına DEK üretme/sarma, meta veri ve 16 MB parça AES-GCM şifreleme/çözme.
* `uploader.js`: `File.slice()` ile 16 MB parça okuma, `file_fingerprint` hesaplama, `concurrency = 2` kuyruk yönetimi, otomatik retry ve kaldığı yerden devam etme (resume).
* `downloader.js`: Küçük dosyalarda `Blob` önizleme; büyük dosyalarda (60 GB+) **File System Access API** ile doğrudan diske akışlı şifre çözme.

### FAZ 4: Google Drive Benzeri Profesyonel PWA Arayüzü
* `index.php`, `manifest.json`, `sw.js` ve modern responsive `app.css` (Dark/Light tema, akıcı animasyonlar).
* `drive.js`, `modal.js`, `transfer.js`: Klasör ağacı, Grid/List görünüm, sürükle-bırak, sağ tık menüsü, anlık yerel arama, medya önizleyici, sağ alt transfer çekmecesi ve otomatik kasa kilidi.

### FAZ 5: Zero-Knowledge Paylaşım, Zamanlayıcı (TTL) ve Governor Motoru
* `ShareController.php` ve istemci tarafı `#ShareKey` URL Fragment paylaşım/çözme ekranı (alıcı için şifresiz sade indirme/önizleme sayfası).
* `Governor.php` ve `bin/governor.php`: 4 emniyet kapısı (inaktiflik, loadavg/RAM, 20 sn / 64 MB bütçe), Crypto-Shredding, yetim `PENDING` temizliği, Copy-on-Write artımlı sıkıştırma ve `CRC32C` bit-rot taraması.
* Yönetici panelinde canlı Inode tasarruf oranı, slab doluluk/ölü alan grafiği ve sistem sağlık özeti.