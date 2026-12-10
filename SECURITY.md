# Security Policy

## Status

VaultX is a young project and has **not been independently audited**. Do not use it as the only copy of data you cannot lose.

## Threat model

**Protected against**

- A passive compromise of the server, database, backups or storage disk: the attacker obtains ciphertext, wrapped keys and
  encrypted metadata, but not the vault passphrase, so not the file contents or names.
- Chunk tampering, swapping, reordering or truncation (AES-GCM with AAD bound to file / chunk index / chunk count).
- Silent disk corruption (CRC32C per frame, verified by the Governor without any key).
- Online guessing of login credentials (Argon2id, rate limiting, optional TOTP 2FA with replay protection).
- Leakage of share keys to the server (key lives in the URL fragment only).

**Not protected against**

- A malicious or compromised server **actively** serving modified JavaScript (the classic web-E2EE limitation).
  Host it yourself, keep it patched, and prefer HTTPS with HSTS.
- A compromised client device (keylogger, malicious browser extension) — the passphrase and keys live in browser memory.
- Offline brute force of a weak vault passphrase (PBKDF2, not a memory-hard KDF). Use a long passphrase.
- Traffic/metadata analysis: file sizes, tree structure, timing and request patterns are visible to the server.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private vulnerability reporting
(*Security → Report a vulnerability* on the repository). Include affected version/commit, reproduction steps and impact.
You can expect an acknowledgement within a few days.

## Operational checklist

- Serve only over HTTPS; keep `APP_ENV=production` and `APP_DEBUG=false`.
- Never commit `.env`; `chmod 600 .env`; rotate DB credentials if the file was ever exposed.
- Keep `src/`, `storage/` and `bin/` outside the web root (or behind the provided `.htaccess` / nginx rules).
- Enable 2FA for every account and keep `ALLOW_REGISTRATION=false` unless you need open sign-up.
