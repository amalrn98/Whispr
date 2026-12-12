# Whispr

<p align="center">
  <strong>Offline, browser-native AES-256-GCM encryption and key-scattered LSB steganography with authenticated headers, optional sender signatures, and enterprise policy controls.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://github.com/amalrn98/whispr/actions/workflows/ci.yml"><img src="https://github.com/amalrn98/whispr/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Status"></a>
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen.svg" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/node-%3E%3D20.0.0-informational.svg" alt="Node 20+">
</p>

---

## Overview

Whispr encrypts text messages and small binary file attachments inside lossless PNG images using standard WebCrypto primitives. It ships with **zero external runtime dependencies**, makes **zero network requests**, and runs off the main UI thread via a dedicated Web Worker.

Two offline frontends are included:
- **Whispr Studio (`whispr-web/index.html`)**: A modern workspace with Encode, Decode, Identity Keys, and Security Policy views, live capacity and entropy meters, pre-decode envelope inspection, and one-click session wiping.
- **Classic UI (`whispr-web/classic.html`)**: A minimal single-column interface linked from the Studio sidebar for quick, lightweight encoding and decoding.

## Key Capabilities

- **Format v3 Authenticated Envelopes**: Full 39-byte header metadata (`magic`, `length`, `version`, `flags`, `kdfTier`, `salt`, `iv`) is bound as AES-256-GCM Additional Authenticated Data (AAD), ensuring any header or ciphertext tampering fails closed.
- **Key-Seeded Scattered LSB Embedding**: Uses HKDF-SHA256 to derive an independent scatter seed driving an unbiased ChaCha20 Sparse Fisher-Yates permutation across RGB least significant bits (alpha is never modified).
- **Configurable KDF Work Factors**: Supports PBKDF2-HMAC-SHA256 at Standard (`600,000`), High (`1,000,000`), or Maximum (`1,500,000`) iterations with a fresh 16-byte random salt per message.
- **Sender Authentication (ECDSA P-256)**: Generate local ECDSA P-256 keypairs, sign hidden payloads, share public JWKs with SHA-256 fingerprints, and verify incoming images against saved trusted contacts.
- **Compression, Attachments, and Expiration**: Optional lossless Deflate compression (`deflate-raw`), embedded binary attachments (up to 512 KB), and enforceable payload expiration timestamps.
- **Enterprise Security Policy**: Configure mandatory passphrases (disabling the public passwordless key), minimum passphrase lengths, strict expiration rejection, automatic clipboard clearing, and idle session wiping, with JSON policy export/import.
- **Pre-Decode Defense**: Validates binary PNG and JPEG magic bytes plus PNG IHDR dimensions before browser image decoding to reject spoofed files and decompression bombs.
- **Full Backward Compatibility**: Seamlessly decodes images created with Whispr v3, v2, and legacy v1, and optionally encodes in v2 format for interoperability.

## Security Model and Known Limitations

Whispr is an educational and privacy engineering tool. Understand these boundaries before relying on it for sensitive workflows:

- **Secrecy depends on passphrase strength.** Without a passphrase (when allowed by policy), Whispr uses a public default key; anyone with Whispr can read the payload. Enable **Require passphrase** in Security Policy to block passwordless use entirely.
- **Steganography is not covert immunity.** Key-scattered LSB embedding eliminates simple sequential top-left artifacts, but advanced statistical steganalysis can still detect modified images.
- **Lossy transforms destroy payloads.** JPEG recompression, resizing, screenshots, and most messaging apps alter pixel values. Always transfer output PNGs as uncompressed files or documents.
- **Sender verification is optional.** Unsigned payloads do not prove who created an image. Use ECDSA P-256 signing and verify the sender's public key fingerprint out-of-band when authenticity matters.
- **Zero-network enforcement.** Both `index.html` and `vercel.json` enforce a strict Content Security Policy (`default-src 'none'; script-src 'self'; style-src 'self'; worker-src 'self'; connect-src 'none'`) with zero `'unsafe-inline'` or `'unsafe-eval'`, verified automatically in CI.

For the complete binary specification and threat model, see [docs/ENTERPRISE_SECURITY.md](docs/ENTERPRISE_SECURITY.md) and [SECURITY.md](SECURITY.md).

## Quick Start

### Option 1: Run Locally with the Built-In Server (Recommended)

Requires Node.js 20 or newer (no `npm install` needed):

```bash
npm run dev
```

Open `http://localhost:3000` in your browser. Running over `localhost` enables off-thread Web Worker execution and full WebCrypto support.

### Option 2: Open Directly from Disk

Open `whispr-web/index.html` (or `whispr-web/classic.html`) directly in any modern browser. Whispr automatically falls back to main-thread execution when opened over `file://`.

### Hosted Copy

A static deployment can be hosted on Vercel or GitHub Pages using the `whispr-web` directory (`whispr-web/vercel.json` ships preconfigured with strict CSP, HSTS, and COOP/COEP/CORP isolation headers). For maximum assurance, clone the repository, verify checksums, and run locally.

## How Format v3 Works

1. **Key Derivation**: A random 16-byte salt and the passphrase pass through PBKDF2-HMAC-SHA256 (`600k` / `1.0M` / `1.5M` iterations), then HKDF-SHA256 expands two independent 256-bit keys: `whispr-v3-aes-gcm` (encryption) and `whispr-v3-scatter` (pixel permutation).
2. **Envelope Preparation**: Messages, optional attachments, expiration timestamps, and ECDSA P-256 signatures are serialized and optionally compressed with `deflate-raw`.
3. **Authenticated Encryption**: The 39-byte sequential prefix (`"WSPR"` | payload length | version `3` | flags | KDF tier | 16-byte salt | 12-byte IV) is passed as Additional Authenticated Data (AAD) to AES-256-GCM.
4. **Embedding**: Transparent cover images are flattened onto an opaque white canvas so premultiplied alpha cannot corrupt bits. The 39-byte prefix is written sequentially, and the ciphertext + 16-byte GCM tag are scattered across the remaining RGB least significant bits (or written sequentially if selected).
5. **Export**: The modified RGBA pixel buffer is exported as a lossless PNG, and temporary pixel and key byte buffers are zeroed in memory.

### Payload Capacity

Available capacity is `floor(width * height * 3 / 8) - 8` bytes. Format v3 uses 47 bytes of fixed header and GCM tag overhead (46 bytes for v2). Compression can increase effective text capacity substantially.

| Image size | Max uncompressed text (v3, UTF-8 bytes) |
| :--- | :--- |
| 500 x 500 px | 93,695 |
| 1000 x 1000 px | 374,945 |
| 1920 x 1080 px | 777,545 |
| 4000 x 3000 px | 4,499,945 |

Upload limits are 128 MB for PNG files (ensuring lossless PNGs generated from high-resolution JPEGs are always decodable), 16 MB for JPEG files, 16,384 px per side, and 40 megapixels total.

## Enterprise CLI and Typed SDK

Whispr includes a zero-dependency Node 20+ CLI (`cli/whispr-cli.js`) and TypeScript definitions (`types/whispr-core.d.ts`) for programmatic and CI/CD use:

```bash
# Generate an ECDSA P-256 sender identity keypair (JSON)
node cli/whispr-cli.js keygen

# Validate PNG/JPEG magic bytes, dimensions, and capacity
node cli/whispr-cli.js inspect-image path/to/cover.png

# Generate SHA-256 and SRI (sha384) integrity manifests for offline distribution
node cli/whispr-cli.js checksums

# Run a live v3 authenticated, scattered, compressed, and signed round-trip check
npm run self-test
```

## Development and Verification

No packages to install. Run the full syntax lint, unit, and security suites with Node 20+:

```bash
npm run lint       # Syntax checks across server, CLI, core, worker, and UI scripts
npm test           # Crypto, steganography, backward-compatibility, CSP, and traversal tests
npm run self-test  # End-to-end v3 signed and scattered CLI verification
npm run build      # Full lint + test gate
```

### Repository Layout

```text
whispr/
  whispr-web/
    index.html          Whispr Studio (2026 workspace UI)
    studio.css          Offline Studio stylesheet (dual Light/Dark theme)
    studio.js           Studio UI controller with Worker client and policy engine
    classic.html        Hardened classic single-column UI
    styles.css          Classic UI stylesheet
    script.js           Classic UI controller
    whispr-core.js      Format v3/v2/v1 crypto, scattered LSB, and header validation
    whispr-worker.js    Off-thread Web Worker for non-blocking crypto operations
    vercel.json         Production CSP, HSTS, and cross-origin isolation headers
  cli/
    whispr-cli.js       Zero-dependency Node 20+ enterprise CLI
  types/
    whispr-core.d.ts    TypeScript declarations for whispr-core.js
  docs/
    ENTERPRISE_SECURITY.md  Format v3 specification and security architecture
  test/
    core.test.js        Format v3/v2/v1 crypto, policy, and upload validation tests
    security.test.js    CSP, zero-network, safe DOM sink, and server confinement tests
  server.js             Zero-dependency hardened local static server (port 3000)
  .github/              CI workflows, issue templates, and PR template
```

## Browser Support

Current versions of Chrome, Edge, Firefox, and Safari supporting WebCrypto (PBKDF2, HKDF, AES-GCM, ECDSA P-256), Canvas, and Web Workers. Lossless compression uses `CompressionStream`/`DecompressionStream` when available and gracefully skips compression otherwise.

## Troubleshooting

| Message | Cause |
| :--- | :--- |
| "Message is too long for this image" | Use a larger cover image, enable Deflate compression, or reduce attachment/message size. |
| "This message is protected by a password" | The payload was encrypted with a passphrase. Enter it and try again. |
| "Decryption failed" | Wrong passphrase, tampered header/pixels, or the image was recompressed/resized. |
| "Security policy requires a password" | Strict policy is enabled under Security Policy. Set a passphrase or adjust policy settings. |
| "This hidden message has expired" | The envelope passed its expiration timestamp and strict expiration rejection is active. |
| "No hidden Whispr message was found" | The image does not contain a Whispr payload or was saved as JPEG after encoding. |

## Legal Notice

This software is provided for educational and legitimate privacy purposes. You are responsible for complying with applicable laws in your jurisdiction. The authors are not responsible for misuse.

## License and Attribution

Whispr is licensed under the **[MIT License](LICENSE)**.
Created and maintained by **[Amal Nair](https://github.com/amalrn98)** (@mythicavalon on Discord).
