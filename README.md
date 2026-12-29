# Aegis Authenticator

A privacy-first, encrypted TOTP authenticator — a Google Authenticator alternative with stronger security guarantees.

**APK size:** **~1.1 MB** versus Google Authenticator's **~8 MB** APK — roughly **7x smaller**, and universal (one file for both armeabi-v7a and arm64-v8a). The web app it wraps is just **~131 KB raw / ~34 KB gzip**, with no backend and no tracking.

## Why it's better than Google Authenticator

| Feature | Google Authenticator | Aegis |
|---|---|---|
| **Secrets at rest** | Stored in plaintext on device | **AES-GCM encrypted**, key derived from your master password (PBKDF2, 150k iterations) |
| **Backups** | Transfer via Google account only | **Encrypted backup files** + **Google Drive backup** via the user's own Google account |
| **Sync / multi-device** | Google account | Connect your Google account — the encrypted vault lives in your Drive, so codes survive app deletion or a lost device |
| **Import** | None | **Import codes from other authenticators** (Google Authenticator, Bitwarden, FreeOTP, CSV, `otpauth://` URIs) |
| **Backend / tracking** | Google account, cloud sync | **Zero backend** — OAuth (PKCE) and Drive calls go straight from the browser to Google, user-initiated only |
| **Configurability** | Fixed | Digits (6/8), period, SHA-1/256/512 per account |
| **Enrollment** | QR scan | QR scan, manual Base32 entry, `otpauth://` URI paste |

## Google account backup

**One-click connect** — no client IDs to paste, no setup screens:

- Open **Settings → Google backup** and tap **Connect**. You'll be taken to Google's sign-in, pick your account, and you're done.
- The encrypted vault is uploaded to your Google Drive under a single `aegis-backup.json` file, so your codes survive app deletion or a lost device. **Restore** pulls it back down and unlocks it with your master password.
- The blob is encrypted with AES-GCM under the master password — Google cannot read the secrets.

**For the developer (one-time setup):** create a *Web application* OAuth client in Google Cloud Console, register **both** redirect URIs (`http://localhost:4173/` for the web app, `https://appassets.androidplatform.net/` for the APK), then paste the Client ID into `CLIENT_ID` in `js/google.js` and rebuild. The app then ships with one-click connect for every user.

## Import from other authenticators

Menu → **Import codes** accepts export files from:

- **Google Authenticator** (`Label,SECRET` text export)
- **Bitwarden / FreeOTP / 1Password-style JSON** exports
- **CSV** (`name,issuer,secret`)
- **`otpauth://` URI** lists

Invalid lines are skipped, and duplicates (issuer + account) are ignored.

## Security model

- Your master password is **never stored or transmitted**. It only exists in memory while the vault is unlocked.
- The vault in `localStorage` is an encrypted blob: `PBKDF2(password, salt, 150000)` -> AES-256-GCM. The wrong password fails the GCM authentication tag check.
- Backups (file or Drive) are the same encrypted blob — safe to store anywhere, useless without the password.
- **Trade-off:** if you forget your master password, your secrets cannot be recovered (by design). Keep a backup somewhere safe; it is only useful *with* the password.

## Run it

```bash
npm start          # serves on http://localhost:4173
npm test           # TOTP engine: RFC 6238 vectors + Base32 vectors
npm run test:vault # encrypted vault create/unlock/backup round-trips
npm run test:import # import parser: other-authenticator export formats
npm run test:google  # PKCE/OAuth URL building
npm run screenshot # render live screenshots in headless Chromium
```

Requires a secure context (`localhost` or HTTPS) for the Web Crypto API.

## Footprint

**APK comparison:** `aegis-authenticator-<version>-universal.apk` is **~1.1 MB**,
versus Google Authenticator's **~8 MB** APK — roughly **7x smaller**. The APK is
universal: a single file that installs on armeabi-v7a and arm64-v8a.

The web app it wraps is static, dependency-free HTML/CSS/JS (the QR generator is
vendored locally, so there are no CDN requests) — **~131 KB raw / ~34 KB gzip**
total payload, with no app runtime and no account system.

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
js/google.js        Google Sign-In (PKCE) + Drive backup/restore
js/import.js        Import parser for other authenticators' export formats
js/icons.js         Inline SVG icon set (no emoji anywhere in the UI)
js/main.js          Entry point
vendor/qrcode.js    Vendored QR code generator (offline, no CDN)
screenshot.mjs      Headless-Chromium screenshot renderer
test/               Node test suites
```

Standards implemented: TOTP (RFC 6238), Base32 (RFC 4648), `otpauth://` URIs (Google Authenticator Key URI format).
