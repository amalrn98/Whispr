# Whispr Enterprise Security Specification

This document describes the Format v3 cryptographic envelope, policy controls, offline isolation guarantees, and release verification workflow.

## 1. Format v3 Cryptographic Design

Whispr v3 builds on native WebCrypto primitives (Node 20+ and modern browsers) with zero external runtime dependencies.

### Key Derivation and Domain Separation
1. The user passphrase and a fresh 16-byte cryptographic salt are processed through **PBKDF2-HMAC-SHA256** using a strict allowlisted KDF tier:
   - Tier `0` (Standard): `600,000` iterations (OWASP / NIST SP 800-132 baseline)
   - Tier `1` (High): `1,000,000` iterations
   - Tier `2` (Maximum): `1,500,000` iterations
2. The 256-bit derived master key is expanded via **HKDF-SHA256** into two independent subkeys:
   - `whispr-v3-aes-gcm`: 256-bit AES-GCM content encryption key.
   - `whispr-v3-scatter`: 256-bit ChaCha20 block-cipher PRNG seed used for Sparse Fisher-Yates bit scattering.

### Full-Header Authenticated Encryption (AAD)
The 39-byte sequential prefix:

```
MAGIC ("WSPR", 4B) | payloadLength (4B BE) | version=3 (1B) | flags (1B) | kdfTier (1B) | salt (16B) | iv (12B)
```

is passed verbatim as **Additional Authenticated Data (AAD)** to AES-256-GCM. Modifying any header field (version, flags, KDF tier, payload length, salt, or IV) invalidates the 128-bit GCM authentication tag and causes decryption to fail closed.

### Key-Seeded Scattered LSB Embedding
When the scattered flag is enabled (default in v3), ciphertext bits are dispersed across all remaining RGB LSB slots in the image using an unbiased Sparse Fisher-Yates permutation seeded by `whispr-v3-scatter`. Alpha channels are never altered. Memory consumption scales with payload size (`O(K)`) rather than total image dimensions.

### Optional Sender Authentication and Envelope Metadata
Inside the encrypted payload (never visible in plaintext), v3 supports:
- **ECDSA P-256 / SHA-256 signatures** over the message, optional attachment, expiration timestamp, salt, and IV, paired with a SHA-256 public key fingerprint.
- **Lossless Deflate compression** (`deflate-raw`) applied automatically when beneficial, with decompression bomb size caps on decode.
- **Expiration timestamps** enforced by enterprise policy on decode.
- **Binary file attachments** encoded inside the encrypted envelope.

## 2. Backward Compatibility

`decode` and `decodeDetailed` remain fully compatible with:
- **v3** (authenticated header, scattered LSB, optional signatures/compression/expiration)
- **v2** (per-message salt, 600,000 PBKDF2 iterations, strict reserved flag validation)
- **v1** (legacy fixed salt, 100,000 PBKDF2 iterations, additive checksum)

## 3. Browser & Hosting Isolation

- **Zero-network CSP**: Both `index.html` and `vercel.json` enforce `default-src 'none'; script-src 'self'; style-src 'self'; worker-src 'self'; img-src 'self' blob: data:; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'` with zero `'unsafe-inline'` or `'unsafe-eval'`.
- **Cross-origin isolation**: Production headers include `COOP: same-origin`, `COEP: require-corp`, `CORP: same-origin`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Strict-Transport-Security`.
- **Pre-decode upload protection**: Binary PNG/JPEG magic bytes and PNG IHDR dimensions are verified before creating Object URLs or invoking the browser image decoder.
- **Off-thread execution**: Heavy cryptographic and pixel-scattering operations run inside `whispr-worker.js` using transferable `ArrayBuffer` objects, with automatic main-thread fallback for `file://` usage.

## 4. Release Integrity Verification

Generate SHA-256 and SRI (`sha384-*`) manifests for offline distribution and audits:

```bash
node cli/whispr-cli.js checksums
node cli/whispr-cli.js self-test
```
