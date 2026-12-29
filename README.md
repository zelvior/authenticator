# Aegis Authenticator

![Aegis Authenticator](logo.png)

A privacy-first, encrypted TOTP authenticator — a Google Authenticator alternative with stronger security guarantees.

## Why it's better than Google Authenticator

| Feature | Google Authenticator | Aegis |
|---|---|---|
| Secrets at rest | Stored in plaintext on device | **AES-GCM encrypted**, key derived from your master password (PBKDF2, 150k iterations) |
| Backups | Transfer via Google account only | **Encrypted backup files** — export/import on any device, no account needed |
| Sync / multi-device | Google account | Encrypted backup files (the backup is useless without the master password) |
| Backend / tracking | Google account, cloud sync | **Zero backend, zero network calls** — everything runs client-side |
| Configurability | Fixed | Digits (6/8), period, SHA-1/256/512 per account |
| Enrollment | QR scan | QR scan, manual Base32 entry, `otpauth://` URI paste |

## Security model

- Your master password is **never stored or transmitted**. It only exists in memory while the vault is unlocked.
- The vault in `localStorage` is an encrypted blob: `PBKDF2(password, salt, 150000)` -> AES-256-GCM. The wrong password fails the GCM authentication tag check.
- Exported backups are the same encrypted blob — safe to store anywhere, useless without the password.
- **Trade-off:** if you forget your master password, your secrets cannot be recovered (by design). Keep a backup file somewhere safe; it is only useful *with* the password.

## Run it

```bash
npm start          # serves on http://localhost:4173
npm test           # TOTP engine: RFC 6238 vectors + Base32 vectors
npm run test:vault # encrypted vault create/unlock/backup round-trips
npm run screenshot # render live screenshots in headless Chromium
```

Requires a secure context (`localhost` or HTTPS) for the Web Crypto API.

## Footprint

The entire app is static, dependency-free HTML/CSS/JS (the QR generator is vendored
locally, so there are no CDN requests). Total payload: **~114 KB raw / ~29 KB gzip**
versus Google Authenticator's ~8 MB install — roughly 70x smaller, with no app
runtime, no account system, and no network calls at all.

## Live renders

`npm run screenshot` renders the app in headless Chromium (via
`@sparticuz/chromium` + `puppeteer-core`) and writes PNGs to `screenshots/`:
the lock screen, the unlocked vault with live codes, dark theme, the add-account
modal, and the account detail view with QR code.

## Architecture

```
index.html          UI markup
css/styles.css      Styling, light/dark themes
js/totp.js          RFC 6238 TOTP + RFC 4648 Base32 + otpauth URI parsing
js/crypto.js        PBKDF2 key derivation, AES-GCM encrypt/decrypt (Web Crypto)
js/vault.js         Encrypted vault persistence (localStorage)
js/ui.js            Lock screen, live codes, scanning, backups, settings
js/icons.js         Inline SVG icon set (no emoji anywhere in the UI)
js/main.js          Entry point
vendor/qrcode.js    Vendored QR code generator (offline, no CDN)
screenshot.mjs      Headless-Chromium screenshot renderer
test/               Node test suites
```

Standards implemented: TOTP (RFC 6238), Base32 (RFC 4648), `otpauth://` URIs (Google Authenticator Key URI format).
