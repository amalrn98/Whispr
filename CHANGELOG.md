# Changelog

## 3.0.0

### Studio Frontend
- Added **Whispr Studio** (`whispr-web/index.html`, `studio.css`, `studio.js`), a modern dual-theme workbench with dedicated Encode, Decode, Identity Keys, and Security Policy views.
- Preserved the hardened classic single-column interface at `whispr-web/classic.html`, reachable from the Studio sidebar.
- Added pre-decode payload inspection, live byte capacity and passphrase strength meters, a local crypto-random passphrase generator, and one-click session wiping.

### Cryptography and Format v3
- Introduced Format v3 with full 39-byte header authentication via AES-256-GCM Additional Authenticated Data (AAD).
- Added HKDF-SHA256 subkey derivation powering key-seeded ChaCha20 Sparse Fisher-Yates scattered LSB embedding across RGB channels.
- Added configurable PBKDF2-HMAC-SHA256 work factors (600,000, 1,000,000, and 1,500,000 iterations).
- Added optional lossless Deflate compression, binary file attachments, payload expiration timestamps, and ECDSA P-256 sender signing with trusted contact verification.
- Moved key derivation, encryption, signing, and bit scattering into a dedicated Web Worker (`whispr-worker.js`) with automatic `file://` fallback.

### Security Hardening
- Extracted all styles into external stylesheets and eliminated `'unsafe-inline'` from both HTML meta CSP and `vercel.json`.
- Added strict cross-origin isolation headers (`COOP`, `COEP`, `CORP`) and expanded `Permissions-Policy` in `whispr-web/vercel.json`.
- Added pre-decode binary PNG/JPEG magic-byte and PNG IHDR dimension checks to reject spoofed uploads and decompression bombs before browser decoding.
- Added fail-fast capacity validation before PBKDF2, strict reserved flag validation on v2 headers, temporary byte buffer zeroization, and upload concurrency guards.
- Added enterprise policy controls (mandatory passphrases, minimum length, expiration rejection, clipboard auto-clear, idle session wipe, and JSON policy profiles).

### Developer Experience and CLI
- Added a zero-dependency hardened local static server (`server.js`) on port 3000 (`npm run dev`).
- Added a zero-dependency Node 20+ enterprise CLI (`cli/whispr-cli.js`), TypeScript definitions (`types/whispr-core.d.ts`), and `docs/ENTERPRISE_SECURITY.md`.
- Expanded automated tests (`test/core.test.js`, `test/security.test.js`) and CI security guards.

### Compatibility
- Images made by v1 and v2 remain fully decodable. Encoding in v2 format remains selectable for legacy compatibility.

## 2.0.0

### Security
- New embedded format (v2) with a random 16 byte salt per message. v1 used one fixed, public salt.
- PBKDF2-SHA256 iterations raised from 100,000 to 600,000.
- The additive checksum is replaced by a "WSPR" marker and the AES-GCM authentication tag.
- The header records whether a password was used, so decoding can ask for one instead of failing with a generic error.

### Fixes
- Transparent PNGs no longer corrupt the hidden data. Transparency is flattened onto white before embedding.
- Capacity is now exact. v1 reserved 100 pixels for an 8 byte header.
- Copying an image to the clipboard now reports failures correctly.
- The capacity indicator colors work in the single-page build.

### Changes
- `index.html` is now fully self-contained. It no longer loads Tailwind from a CDN, so the app really works offline.
- Removed `index-offline.html`, the stale `whispr-web-complete.zip`, the duplicate `whispr-web/README.md` and the empty `favicon.ico`.
- Encryption and steganography moved to `whispr-core.js` and are covered by tests.
- Dark mode follows the system setting until the user chooses.
- Drop zones are keyboard accessible, and alerts are announced to screen readers.
- Documentation rewritten to describe the security model accurately.

### Compatibility
- Images made by v1 can still be decoded.

## 1.0.0

- Initial release.
