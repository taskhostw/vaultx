# VaultX

**Kendi sunucunuzda barındırılan, sıfır-bilgi (zero-knowledge) kişisel bulut depolama: saf PHP + MySQL, framework yok, `vendor/` yok.**

Dosyalarınız makinenizden çıkmadan **tarayıcıda şifrelenir**. Sunucu yalnızca şifreli veriyi ve sarılmış (wrapped) anahtarları saklar;
sunucu veya veritabanı tamamen ele geçirilse bile dosya içerikleri ve adları okunamaz. Arayüz bir Drive gibidir (klasörler, sürükle-bırak,
önizleme, arama, paylaşım linkleri, PWA) ama ucuz bir paylaşımlı hosting veya harici HDD'li bir mini PC üzerinde çalışacak şekilde tasarlanmıştır.

> 🇬🇧 English: [README.md](README.md) · Özgün tasarım şartnamesi: [docs/ARCHITECTURE.tr.md](docs/ARCHITECTURE.tr.md)

## Artıları

- **Zero-knowledge uçtan uca şifreleme:** AES-256-GCM; her dosya için rastgele anahtar (DEK); DEK'ler, kasa parolanızdan Web Crypto ile
  PBKDF2-SHA256 (≥ 600.000 iterasyon) kullanılarak türetilen ana anahtarla (KEK) sarılır. KEK yalnızca tarayıcı RAM'indedir.
  Dosya adı, MIME, boyut ve küçük resimler de şifrelidir. Her 16 MB'lık parça; dosyasına, sırasına ve toplam parça sayısına bağlı AAD ile
  doğrulanır; parçalar fark edilmeden değiştirilemez, yer değiştirilemez, kesilemez.
- **Zero-knowledge paylaşım linkleri:** `https://host/s/<token>#<ShareKey>`. Anahtar URL fragment'indedir; tarayıcılar bunu sunucuya asla
  göndermez. Linkler süreli (TTL) ve/veya okuma sayısı sınırlı olabilir.
- **Dev dosyalar, küçük RAM:** her şey 16 MB parçalarla akıtılır (sunucuda 64 KB I/O tamponu). Doğrulandı: PHP `memory_limit=12M` ile
  48 MB'lık yükleme ve indirme. Kaldığı yerden devam eden yüklemeler, varsayılan 2 eşzamanlı parça.
- **Inode dostu depolama:** küçük dosyalar 256–512 MB'lık paket dosyalarına (`.vpack`) eklenir, büyük dosyalar (≥ 64 MB) kendi
  konteynerine yazılır, klasörler sanaldır (0 inode). Inode kotalı hostingler için ideal.
- **ACID metaveri, çökmeye dayanıklı yazma:** MySQL/InnoDB üzerinde iki fazlı append-commit: ofset rezerve et → baytları akıt → onayla.
  Yarım kalan parçalar otomatik temizlenir.
- **Kendi kendine bakım:** cron ile çalışan "Governor" yalnızca sunucu boştayken çalışır (aktivite, load-average ve RAM kapıları;
  20 sn / 64 MB bütçe) ve TTL **crypto-shredding**, yetim temizliği, copy-on-write sıkıştırma ve **bit-rot taraması** (CRC32C, anahtar gerekmez) yapar.
- **Varsayılan olarak sağlamlaştırılmış:** Argon2id giriş hash'i (bilinmeyen kullanıcıda zamanlama eşitleme), TOTP 2FA (RFC 6238 +
  kurtarma kodları, tekrar saldırısı koruması, sırlar diskte şifreli), CSRF, `__Host-` HttpOnly SameSite=Strict oturum, rate limit, sıkı CSP.
- **Build adımı yok:** saf ES modülleri, npm yok. PHP hosting'e atıp çalıştırın.

## Dürüst sınırlamalar

Önemli verileri VaultX'e emanet etmeden önce lütfen okuyun.

| Alan | Sınırlama |
|---|---|
| **Web ile dağıtılan kriptografi** | Şifrelemeyi yapan JavaScript'i sunucu verir. *Kötü niyetli veya ele geçirilmiş bir sunucu değiştirilmiş JS sunup kasa parolanızı çalabilir.* Sıkı CSP enjeksiyonu sınırlar ama imzalı/sabitlenmiş bir paket yoktur. Buradaki "zero-knowledge", *pasif bir sunucu sızıntısının zararsız olması* demektir; *kötü niyetli bir sunucu operatörünün zararsız olması* değil. Kontrol ettiğiniz bir sunucuda barındırın. |
| **Kurtarma yok** | Kasa parolasını kaybederseniz veri gider. Sıfırlama ve emanet (escrow) yoktur (tasarım gereği). |
| **KDF** | Web Crypto Argon2/scrypt değil PBKDF2 sunar; zayıf parolaya kaba kuvvet, bellek-yoğun bir KDF'ye göre daha ucuzdur. Uzun bir parola kullanın (5+ rastgele kelime). |
| **Metaveri sızıntısı** | Sunucu klasör ağacının şeklini, dosya boyutlarını (ve gzip sıkıştırılabilirliğini), parça sayılarını, zaman damgalarını, paylaşım aktivitesini ve isteklerin IP/UA bilgisini görür. Ad/MIME/küçük resimler şifrelidir. |
| **Tek kullanıcı odaklı** | Ekip çalışma alanı, paylaşımlı klasör veya kullanıcı bazlı ACL yok. Paylaşım dosya başına linktir. Ek kullanıcılar kurulum betiğiyle eklenebilir. |
| **İstemci tarafı arama** | Metaveri tarayıcıda çözülür ve RAM'de aranır; binlerce dosyada anlıktır, 100.000+ öğe için tasarlanmamıştır. |
| **Eksik özellikler** | Sürümleme, tekilleştirme (dedup), delta/masaüstü senkron istemcisi ve yerel mobil uygulama yok (kurulabilir PWA). Önizleme: görsel, PDF, metin/kod, ses, video. |
| **Tarayıcı desteği** | 256 MB+ dosyaların doğrudan diske akıtılması File System Access API (Chromium) kullanır. Diğer tarayıcılarda Service Worker yedeği kullanılır (daha az test edildi). |
| **Teknoloji** | PHP ≥ 8.3 (64-bit) ve MySQL 8.0+/MariaDB 10.6+ gerekir. Hedef Linux hosting'dir (Governor mümkünse `/proc/loadavg` okur). Arayüz şimdilik **yalnızca Türkçe**. |
| **Tek düğüm** | Replikasyon yok. Veritabanını **ve** `storage/` klasörünü birlikte yedekleyin (aşağıya bakın). |

## Nasıl çalışır

```
Tarayıcı                                             Sunucu (PHP)                      Disk / MySQL
────────                                             ────────────                      ────────────
parola ─PBKDF2→ KEK (yalnızca RAM)
dosya ─gzip?→ 16 MB parça ─AES-GCM(DEK, AAD)→ ───PUT /api/upload/chunk──▶ ofset rezerve (TX1) ─▶ slabs / chunks (PENDING)
DEK ─sar(KEK)→ wrapped_dek  (+ şifreli metaveri)                           64 KB akış → .vpack çerçevesi (VPK1 + CRC32C)
                                                                          onay (TX2)          ─▶ chunks (COMMITTED)
indirme: fseek(ofset) → şifreli akış ─────────────────────────────────▶ tarayıcıda çöz → Blob / File System Access API
paylaşım: rastgele ShareKey DEK'i sarar; ShareKey yalnızca #fragment içinde gider
```

Çerçeve formatı (`.vpack`): `"VPK1" | flags | len | chunk-UUID | IV | şifreli veri | GCM etiketi | CRC32C` (57 B ek yük). CRC şifreli veriyi
kapsadığından sunucu, hiçbir anahtar olmadan disk bozulmasını tespit eder. Ayrıntılar ve şema: [docs/ARCHITECTURE.tr.md](docs/ARCHITECTURE.tr.md).

## Gereksinimler

- PHP **8.3+**, 64-bit; `pdo_mysql`, `openssl`, `mbstring`, `hash` (`crc32c` ile) ve Argon2id desteği
- MySQL **8.0+** veya MariaDB **10.6+** (InnoDB, `utf8mb4`)
- Apache (`mod_rewrite`, `mod_headers`) veya nginx + PHP-FPM, **HTTPS** üzerinden
- PHP 8.5 + MySQL 8.4 ile geliştirildi ve test edildi.

## Hızlı başlangıç (yerel)

```bash
git clone https://github.com/taskhostw/vaultx.git && cd vaultx
cp .env.example .env            # DB_* (ve APP_URL) ayarlayın; yer tutucu sırları kurulum betiği değiştirir
php bin/install.php             # APP_TOTP_KEY / APP_SHARE_HMAC_KEY üretir, şemayı kurar, ilk kullanıcıyı sorar
php -S 127.0.0.1:8080 -t public public/router.php
```

<http://127.0.0.1:8080> adresini açın, hesap parolasıyla giriş yapın, ilk girişte **kasa parolanızı** belirleyin.
Bunlar iki farklı sırdır: giriş parolası yalnızca sunucuya kimlik doğrular; kasa parolası tarayıcınızdan asla çıkmaz.

Etkileşimsiz kurulum: `php bin/install.php --non-interactive --username=admin --password='…'` (`--create-db`, DB kullanıcınızın yetkisi varsa veritabanını da oluşturur).

## Üretim ortamı

1. **Document root = `public/`.** Hosting paneliniz kök dizini zorluyorsa, depodaki kök `.htaccess` `src/`, `storage/`, `bin/` ve nokta dosyalarını
   engeller ve isteği `public/`'e yönlendirir. nginx için: [docs/nginx.conf.example](docs/nginx.conf.example) (test edilmemiş şablon).
2. `.env.example` → `.env`; `APP_URL`, DB bilgilerini ayarlayın; `APP_ENV=production`, `APP_DEBUG=false` kalsın. **`.env`'i asla commit'lemeyin.**
3. `chmod 600 .env`; `storage/` yalnızca PHP kullanıcısı tarafından yazılabilir olsun.
4. Cron (15 dakikada bir):
   ```
   */15 * * * * /usr/bin/php /yol/vaultx/bin/governor.php >> /yol/vaultx/storage/logs/cron.log 2>&1
   ```
   Elle çalıştırma: `php bin/governor.php --force --dry-run --json`.
5. `/api/upload/chunk` için ≥ 17 MB istek gövdesine ve ≥ 120 sn PHP çalışma süresine izin verin; PHP `memory_limit` 32M yeterlidir.
6. İsteğe bağlı: uygulamada *Güvenlik* bölümünden 2FA'yı açın. Herkese açık kayıt varsayılan olarak kapalıdır (`ALLOW_REGISTRATION=false`).

### Yedekleme

Veritabanı **sarılmış anahtarları ve parça haritasını**, `storage/slabs/` ise şifreli veriyi tutar. Biri tek başına işe yaramaz; geri yüklemek için
ikisi de gerekir. Aynı andan bir veritabanı dökümü ve `storage/slabs/` kopyası alın (veya yazmaları kısa süre durdurun), ayrıca `.env` dosyasını saklayın
(`APP_TOTP_KEY` 2FA sırlarını diskte korur). Kasa parolanız hiçbir yedekten geri getirilemez.

## Testler

```bash
php tests/run.php     # TOTP vektörleri (RFC 6238), VPK1 çerçeve kodeği, bit-rot tespiti, statik korumalar (DB gerekmez)
```

Uçtan uca akış (giriş → kasa kurulumu → iki kademede 3 dosya yükleme → SHA-256'sı birebir aynı indirme → paylaşım linki → silme/crypto-shred →
Governor sıkıştırma/tarama, bit-rot tespiti) MySQL 8.4 üzerinde elle doğrulandı.

## Güvenlik

Tehdit modeli ve açık bildirimi için [SECURITY.md](SECURITY.md). VaultX **bağımsız bir güvenlik denetiminden geçmemiştir**.

## Lisans

[MIT](LICENSE)

## Yazar

**Behçet Akbulut**, yapay zekâ ve full-stack yazılım geliştirici.

- Proje sayfası: [behcet.tr/projeler/vaultx](https://behcet.tr/projeler/vaultx)
- Web sitesi: [behcet.tr](https://behcet.tr)
- LinkedIn: [linkedin.com/in/behcet-akbulut](https://www.linkedin.com/in/behcet-akbulut)
- GitHub: [github.com/taskhostw](https://github.com/taskhostw)
