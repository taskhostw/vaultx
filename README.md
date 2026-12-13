# VaultX

**Self-hosted, zero-knowledge personal cloud storage: plain PHP + MySQL, no framework, no `vendor/`.**

Your files are encrypted **in the browser** before they leave your machine. The server only ever stores
ciphertext and wrapped keys, so even a full server/database compromise does not reveal file contents or names.
It looks and feels like a drive (folders, drag & drop, preview, search, share links, PWA) but is designed to run
on a cheap shared host or a mini PC with an external HDD.

> 🇹🇷 Türkçe dokümantasyon: [README.tr.md](README.tr.md) · Original design spec (Turkish): [docs/ARCHITECTURE.tr.md](docs/ARCHITECTURE.tr.md)

## Highlights

- **Zero-knowledge E2EE:** AES-256-GCM, a random key per file (DEK), wrapped by a master key (KEK) derived from your
  vault passphrase with PBKDF2-SHA256 (≥ 600 000 iterations) via Web Crypto. The KEK lives only in browser memory.
  File names, MIME types, sizes and thumbnails are encrypted too. Each 16 MB chunk is authenticated with AAD that binds it to
  its file, index and total count, so chunks cannot be swapped, reordered or truncated undetected.
- **Zero-knowledge share links:** `https://host/s/<token>#<ShareKey>`. The key is in the URL fragment, which browsers never
  send to the server. Links can expire (TTL) and/or limit the number of reads.
- **Huge files, tiny RAM:** everything is streamed in 16 MB chunks (64 KB I/O buffers on the server). Verified: a 48 MB
  upload and download with PHP `memory_limit=12M`. Resumable uploads (fingerprint-based), 2 parallel chunks by default.
- **Inode-friendly storage:** small files are appended into 256–512 MB packfiles (`.vpack`), large files (≥ 64 MB) get one
  container each, and folders are virtual (0 inodes). Great for hosts with inode quotas.
- **ACID metadata, crash-safe writes:** MySQL/InnoDB with a two-phase append-commit: reserve offset → stream bytes → commit.
  Half-written chunks are garbage-collected.
- **Self-maintaining:** a cron "Governor" runs only when the server is idle (activity, load-average and RAM gates, 20 s / 64 MB
  budget) and does TTL **crypto-shredding**, orphan cleanup, copy-on-write compaction and **bit-rot scrubbing** (CRC32C, no key needed).
- **Hardened by default:** Argon2id login hashes with timing-equalised unknown-user path, TOTP 2FA (RFC 6238 + recovery codes, replay
  protection, secrets encrypted at rest), CSRF tokens, `__Host-` HttpOnly SameSite=Strict sessions, rate limiting, strict CSP.
- **No build step:** vanilla ES modules, no npm. Drop it on a PHP host.

## Honest limitations

Please read these before trusting VaultX with anything important.

| Area | Limitation |
|---|---|
| **Web-delivered crypto** | The server delivers the JavaScript that does the encryption. A *malicious or compromised server can serve modified JS* and capture your passphrase. A strict CSP limits injection, but there is no signed/pinned bundle. "Zero-knowledge" here means *a passive server breach is harmless*, not *a hostile server operator is harmless*. Self-host on a server you control. |
| **No recovery** | Lose the vault passphrase and the data is gone. There is no reset, no escrow (by design). |
| **KDF** | Web Crypto offers PBKDF2, not Argon2/scrypt, so brute-forcing a weak passphrase is cheaper than with a memory-hard KDF. Use a long passphrase (5+ random words). |
| **Metadata leakage** | The server sees the folder tree shape, file sizes (and gzip-compressibility), chunk counts, timestamps, share activity and IP/UA of requests. Names/MIME/thumbnails are encrypted. |
| **Single-user focus** | No team workspaces, shared folders or per-user ACLs. Sharing is per-file link. Extra users can be created via the installer. |
| **Client-side search** | Metadata is decrypted in the browser and searched in RAM; instant for thousands of files, but not designed for 100 000+ items. |
| **Feature gaps** | No versioning, deduplication, delta/desktop sync client or native mobile apps (it is an installable PWA). Previews cover images, PDF, text/code, audio, video. |
| **Browser support** | Streaming 256 MB+ downloads straight to disk uses the File System Access API (Chromium). Other browsers use a Service Worker fallback (less tested). |
| **Stack** | Needs PHP ≥ 8.3 (64-bit) and MySQL 8.0+/MariaDB 10.6+. Linux hosting is the target (Governor reads `/proc/loadavg` when available). UI is currently **Turkish only**. |
| **Single node** | No replication. Back up the database **and** `storage/` together (see below). |

## How it works

```
Browser                                              Server (PHP)                      Disk / MySQL
───────                                              ────────────                      ────────────
passphrase ─PBKDF2→ KEK (RAM only)
file ─gzip?→ 16 MB chunks ─AES-GCM(DEK, AAD)→ ───PUT /api/upload/chunk──▶ reserve offset (TX1) ─▶ slabs / chunks (PENDING)
DEK ─wrap(KEK)→ wrapped_dek  (+ enc. metadata)                              stream 64 KB → .vpack frame (VPK1 + CRC32C)
                                                                           commit (TX2)       ─▶ chunks (COMMITTED)
download: fseek(offset) → stream ciphertext ─────────────────────────────▶ decrypt in browser → Blob / File System Access API
share:    ShareKey (random) wraps the DEK; ShareKey goes only in the #fragment
```

Frame format (`.vpack`): `"VPK1" | flags | len | chunk-UUID | IV | ciphertext | GCM tag | CRC32C` (57 B overhead). Because the CRC covers
ciphertext, the server can detect disk corruption without any key. Details and schema: [docs/ARCHITECTURE.tr.md](docs/ARCHITECTURE.tr.md).

## Requirements

- PHP **8.3+**, 64-bit, with `pdo_mysql`, `openssl`, `mbstring`, `hash` (with `crc32c`) and Argon2id support
- MySQL **8.0+** or MariaDB **10.6+** (InnoDB, `utf8mb4`)
- Apache (`mod_rewrite`, `mod_headers`) or nginx + PHP-FPM, served over **HTTPS**
- Developed and tested with PHP 8.5 + MySQL 8.4.

## Quick start (local)

```bash
git clone https://github.com/taskhostw/vaultx.git && cd vaultx
cp .env.example .env            # set DB_* (and APP_URL); placeholder secrets are replaced by the installer
php bin/install.php             # generates APP_TOTP_KEY / APP_SHARE_HMAC_KEY, creates the schema, asks for the first user
php -S 127.0.0.1:8080 -t public public/router.php
```

Open <http://127.0.0.1:8080>, sign in with the account password, then choose your **vault passphrase** on first login.
These are two different secrets: the login password only authenticates to the server; the vault passphrase never leaves your browser.

Non-interactive install: `php bin/install.php --non-interactive --username=admin --password='…'` (`--create-db` also creates the database if your DB user may).

## Production

1. **Document root = `public/`.** If your host forces the project root, the bundled root `.htaccess` blocks `src/`, `storage/`, `bin/`
   and dotfiles and forwards to `public/`.
   nginx users: see [docs/nginx.conf.example](docs/nginx.conf.example) (untested template).
2. Copy `.env.example` → `.env`, set `APP_URL`, DB credentials and keep `APP_ENV=production`, `APP_DEBUG=false`. **Never commit `.env`.**
3. `chmod 600 .env`; make `storage/` writable by the PHP user only.
4. Cron (every 15 minutes):
   ```
   */15 * * * * /usr/bin/php /path/to/vaultx/bin/governor.php >> /path/to/vaultx/storage/logs/cron.log 2>&1
   ```
   Manual run: `php bin/governor.php --force --dry-run --json`.
5. Allow ≥ 17 MB request bodies and ≥ 120 s PHP execution time on `/api/upload/chunk`; PHP `memory_limit` of 32M is plenty.
6. Optional: enable 2FA in *Security* inside the app. Public registration is off by default (`ALLOW_REGISTRATION=false`).

### Backup

The database holds the **wrapped keys and the chunk map**; `storage/slabs/` holds the ciphertext. Either one alone is useless, and both
are required to restore. Take a database dump and a copy of `storage/slabs/` from the same moment (or stop writes briefly), and keep a
copy of `.env` (`APP_TOTP_KEY` protects 2FA secrets at rest). Your vault passphrase is **not** recoverable from any backup.

## Tests

```bash
php tests/run.php     # TOTP vectors (RFC 6238), VPK1 frame codec, bit-rot detection, static guards (no DB needed)
```

An end-to-end pass (login → vault init → upload 3 files across both tiers → download with byte-identical SHA-256 → share link →
delete/crypto-shred → Governor compaction/scrub, bit-rot detection) was verified manually against MySQL 8.4.

## Project layout

```
public/    web root: SPA (index.php, assets/js, css, sw.js, manifest) + api/index.php front controller
src/       PHP core (Config, Database, Http, Security, Storage, Controllers), not web-accessible
bin/       CLI: install.php (schema + first user), governor.php (maintenance cron)
storage/   runtime data (slabs, logs, rate-limit), web access denied, git-ignored
docs/      architecture spec, nginx template
tests/     dependency-free unit tests
```

## Security

See [SECURITY.md](SECURITY.md) for the threat model and how to report vulnerabilities. VaultX has **not** had an independent security audit.

## License

[MIT](LICENSE)

## Author

**Behçet Akbulut**, AI operator and full-stack developer.

- Project page: [behcet.tr/en/projects/vaultx](https://behcet.tr/en/projects/vaultx)
- Website: [behcet.tr](https://behcet.tr)
- LinkedIn: [linkedin.com/in/behcet-akbulut](https://www.linkedin.com/in/behcet-akbulut)
- GitHub: [github.com/taskhostw](https://github.com/taskhostw)
