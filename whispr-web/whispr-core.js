/**
 * Whispr core: authenticated encryption, keyed scattered LSB steganography,
 * optional lossless compression, ECDSA P-256 sender signatures, enterprise
 * policy enforcement, and binary image header validation.
 *
 * This file has no DOM dependencies. It runs in browsers (window.WhisprCore),
 * Web Workers (self.WhisprCore), and Node 20+ (require).
 *
 * Embedded layouts (bits written MSB first, one bit per R, G, or B byte;
 * alpha is never modified):
 *
 *   v3 (default):
 *     Sequential prefix (39 bytes = 312 bits):
 *       "WSPR" (4) | payload length (4, BE) | version=3 (1) | flags (1) |
 *       kdfTier (1) | salt (16) | iv (12)
 *     Ciphertext + 16-byte GCM tag (payloadLength - 31 bytes):
 *       Authenticated with AES-256-GCM using the entire 39-byte prefix as AAD.
 *       Embedded sequentially or key-scattered across all remaining RGB bits
 *       via Sparse Fisher-Yates seeded from HKDF-SHA256("whispr-v3-scatter").
 *
 *   v2 (decode + optional encode):
 *     "WSPR" (4) | payload length (4, BE) | version=2 (1) | flags (1) |
 *     salt (16) | iv (12) | AES-GCM ciphertext + tag
 *
 *   v1 (legacy, decode only):
 *     length (4, BE) | checksum (4, BE) | iv (12) | AES-GCM ciphertext + tag
 */
(function (root, factory) {
    const api = factory();
    if (typeof module === 'object' && module.exports) {
        module.exports = api;
    } else {
        root.WhisprCore = api;
    }
})(typeof self !== 'undefined' ? self : this, function () {
    'use strict';

    const MAGIC = [0x57, 0x53, 0x50, 0x52]; // "WSPR"
    const FORMAT_VERSION = 3;
    const V2_FORMAT_VERSION = 2;

    const FLAG_PASSWORD = 1 << 0;   // 0x01
    const FLAG_SCATTERED = 1 << 1;  // 0x02
    const FLAG_COMPRESSED = 1 << 2; // 0x04
    const FLAG_SIGNED = 1 << 3;     // 0x08
    const FLAG_ENVELOPE = 1 << 4;   // 0x10
    const V3_KNOWN_FLAGS = FLAG_PASSWORD | FLAG_SCATTERED | FLAG_COMPRESSED | FLAG_SIGNED | FLAG_ENVELOPE;

    const KDF_TIERS = Object.freeze({
        0: 600000,   // Standard (OWASP / NIST baseline)
        1: 1000000,  // High (Enterprise)
        2: 1500000   // Maximum
    });

    const SALT_LEN = 16;
    const IV_LEN = 12;
    const TAG_LEN = 16;
    const HEADER_BYTES = 8; // magic + payload length
    const V2_PAYLOAD_OVERHEAD = 1 + 1 + SALT_LEN + IV_LEN + TAG_LEN; // 46
    const V3_PREFIX_AFTER_HEADER = 1 + 1 + 1 + SALT_LEN + IV_LEN;    // 31
    const V3_PAYLOAD_OVERHEAD = V3_PREFIX_AFTER_HEADER + TAG_LEN;    // 47
    const V3_TOTAL_PREFIX_BYTES = HEADER_BYTES + V3_PREFIX_AFTER_HEADER; // 39
    const PBKDF2_ITERATIONS = KDF_TIERS[0];
    const MAX_UINT32 = 0xffffffff;

    const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
    const PNG_IHDR = [0x49, 0x48, 0x44, 0x52]; // "IHDR"
    const DEFAULT_MAX_PIXELS = 40 * 1000 * 1000;
    const DEFAULT_MAX_DIMENSION = 16384;
    // A lossless RGB PNG of up to 40 MP can reach ~115 MB; 128 MB ensures any
    // PNG produced by encode() is always accepted by decode().
    const DEFAULT_MAX_PNG_BYTES = 128 * 1024 * 1024;
    const DEFAULT_MAX_JPEG_BYTES = 16 * 1024 * 1024;
    const LIMITS = Object.freeze({
        maxPngBytes: DEFAULT_MAX_PNG_BYTES,
        maxJpegBytes: DEFAULT_MAX_JPEG_BYTES,
        maxPixels: DEFAULT_MAX_PIXELS,
        maxDimension: DEFAULT_MAX_DIMENSION
    });

    // Used when the user sets no password. This value is public, so a message
    // encrypted with it is obfuscated, not secret.
    const DEFAULT_PASSPHRASE = 'whispr-default-key-2024';

    const LEGACY_SALT = 'whispr-salt-2024';
    const LEGACY_ITERATIONS = 100000;

    class WhisprError extends Error {
        constructor(code, message) {
            super(message);
            this.name = 'WhisprError';
            this.code = code;
        }
    }

    function getCrypto() {
        const c = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
        if (!c || !c.subtle) {
            throw new WhisprError(
                'NO_CRYPTO',
                'WebCrypto is not available. Open Whispr over HTTPS, from localhost, or as a local file.'
            );
        }
        return { subtle: c.subtle, getRandomValues: (a) => c.getRandomValues(a) };
    }

    function zeroBuffer(buf) {
        if (buf && typeof buf.fill === 'function') {
            buf.fill(0);
        }
    }

    function assertValidPixels(pixels) {
        if (!(pixels instanceof Uint8ClampedArray || pixels instanceof Uint8Array)) {
            throw new WhisprError('INVALID_INPUT', 'Pixel buffer must be a Uint8ClampedArray or Uint8Array.');
        }
        if (pixels.length === 0 || pixels.length % 4 !== 0) {
            throw new WhisprError('INVALID_INPUT', 'Pixel buffer length must be a positive multiple of 4 (RGBA).');
        }
    }

    function assertValidMessage(message) {
        if (typeof message !== 'string') {
            throw new WhisprError('INVALID_INPUT', 'Message must be a string.');
        }
    }

    function normalizePassword(password) {
        if (password === undefined || password === null) return '';
        if (typeof password !== 'string') {
            throw new WhisprError('INVALID_INPUT', 'Password must be a string.');
        }
        return password;
    }

    function resolveKdfTier(tier) {
        if (tier === undefined || tier === null) return 0;
        if (!Number.isInteger(tier) || !Object.prototype.hasOwnProperty.call(KDF_TIERS, tier)) {
            throw new WhisprError('INVALID_INPUT', 'Invalid KDF tier. Allowed values are 0, 1, or 2.');
        }
        return tier;
    }

    function bytesToBase64(bytes) {
        if (typeof Buffer !== 'undefined') {
            return Buffer.from(bytes).toString('base64');
        }
        let binary = '';
        const chunk = 0x8000;
        for (let i = 0; i < bytes.length; i += chunk) {
            binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
        }
        return btoa(binary);
    }

    function base64ToBytes(b64) {
        if (typeof b64 !== 'string') {
            throw new WhisprError('INVALID_INPUT', 'Expected base64 string.');
        }
        if (typeof Buffer !== 'undefined') {
            return new Uint8Array(Buffer.from(b64, 'base64'));
        }
        const binary = atob(b64);
        const out = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            out[i] = binary.charCodeAt(i);
        }
        return out;
    }

    function bytesToHex(bytes) {
        let out = '';
        for (let i = 0; i < bytes.length; i++) {
            out += bytes[i].toString(16).padStart(2, '0');
        }
        return out;
    }

    // ---- compression helpers (native CompressionStream when available) ----

    async function compressBytes(input) {
        if (typeof CompressionStream === 'undefined') return null;
        try {
            const cs = new CompressionStream('deflate-raw');
            const writer = cs.writable.getWriter();
            const writePromise = writer.write(input).then(() => writer.close());
            const chunks = [];
            const reader = cs.readable.getReader();
            let total = 0;
            while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                chunks.push(value);
                total += value.length;
            }
            await writePromise;
            const out = new Uint8Array(total);
            let offset = 0;
            for (const c of chunks) {
                out.set(c, offset);
                offset += c.length;
            }
            return out;
        } catch {
            return null;
        }
    }

    async function decompressBytes(input, maxOutputBytes) {
        if (typeof DecompressionStream === 'undefined') {
            throw new WhisprError('UNSUPPORTED_FEATURE', 'This browser cannot decompress compressed payloads.');
        }
        const limit = maxOutputBytes || 32 * 1024 * 1024;
        const ds = new DecompressionStream('deflate-raw');
        const writer = ds.writable.getWriter();
        const writePromise = writer.write(input).then(() => writer.close());
        const chunks = [];
        const reader = ds.readable.getReader();
        let total = 0;
        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            total += value.length;
            if (total > limit) {
                try {
                    await reader.cancel();
                } catch {
                    // ignore cancel error
                }
                throw new WhisprError('DECRYPT_FAILED', 'Decompressed payload exceeds safety limits.');
            }
            chunks.push(value);
        }
        await writePromise;
        const out = new Uint8Array(total);
        let offset = 0;
        for (const c of chunks) {
            out.set(c, offset);
            offset += c.length;
        }
        return out;
    }

    // ---- key derivation ----

    async function deriveLegacyKey(passphrase, salt, iterations) {
        const { subtle } = getCrypto();
        const passphraseBytes = new TextEncoder().encode(passphrase);
        try {
            const material = await subtle.importKey(
                'raw',
                passphraseBytes,
                'PBKDF2',
                false,
                ['deriveKey']
            );
            return await subtle.deriveKey(
                { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
                material,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt']
            );
        } finally {
            zeroBuffer(passphraseBytes);
        }
    }

    async function deriveV3Keys(passphrase, salt, iterations) {
        const { subtle } = getCrypto();
        const enc = new TextEncoder();
        const passphraseBytes = enc.encode(passphrase);
        let pbkdfBits = null;
        try {
            const baseKey = await subtle.importKey(
                'raw',
                passphraseBytes,
                'PBKDF2',
                false,
                ['deriveBits']
            );
            pbkdfBits = new Uint8Array(
                await subtle.deriveBits(
                    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
                    baseKey,
                    256
                )
            );
            const hkdfKey = await subtle.importKey(
                'raw',
                pbkdfBits,
                'HKDF',
                false,
                ['deriveKey', 'deriveBits']
            );
            const aesKey = await subtle.deriveKey(
                { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('whispr-v3-aes-gcm') },
                hkdfKey,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt']
            );
            const scatterSeed = new Uint8Array(
                await subtle.deriveBits(
                    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('whispr-v3-scatter') },
                    hkdfKey,
                    256
                )
            );
            return { aesKey, scatterSeed };
        } finally {
            zeroBuffer(passphraseBytes);
            zeroBuffer(pbkdfBits);
        }
    }

    // ---- ECDSA P-256 sender identity keys & verification ----

    async function publicKeyFingerprint(publicJwk) {
        const { subtle } = getCrypto();
        if (!publicJwk || publicJwk.kty !== 'EC' || publicJwk.crv !== 'P-256' || !publicJwk.x || !publicJwk.y) {
            throw new WhisprError('INVALID_INPUT', 'Invalid ECDSA P-256 public key JWK.');
        }
        const canonical = JSON.stringify({ crv: publicJwk.crv, kty: publicJwk.kty, x: publicJwk.x, y: publicJwk.y });
        const digest = new Uint8Array(await subtle.digest('SHA-256', new TextEncoder().encode(canonical)));
        return bytesToHex(digest.subarray(0, 16)).match(/.{1,4}/g).join(':');
    }

    async function generateIdentityKeyPair() {
        const { subtle } = getCrypto();
        const pair = await subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' },
            true,
            ['sign', 'verify']
        );
        const publicJwk = await subtle.exportKey('jwk', pair.publicKey);
        const privateJwk = await subtle.exportKey('jwk', pair.privateKey);
        const fingerprint = await publicKeyFingerprint(publicJwk);
        return {
            algorithm: 'ECDSA-P256',
            createdAt: new Date().toISOString(),
            fingerprint,
            publicJwk: { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y },
            privateJwk
        };
    }

    function buildSignatureTranscript(fields) {
        return new TextEncoder().encode(
            JSON.stringify({
                v: 3,
                m: fields.m,
                f: fields.f || null,
                exp: fields.exp || null,
                salt: fields.salt,
                iv: fields.iv
            })
        );
    }

    async function signEnvelope(privateJwk, fields) {
        const { subtle } = getCrypto();
        const key = await subtle.importKey(
            'jwk',
            privateJwk,
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['sign']
        );
        const transcript = buildSignatureTranscript(fields);
        const sig = new Uint8Array(
            await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, transcript)
        );
        return bytesToBase64(sig);
    }

    async function verifyEnvelopeSignature(publicJwk, signatureB64, fields) {
        const { subtle } = getCrypto();
        try {
            const key = await subtle.importKey(
                'jwk',
                { kty: publicJwk.kty, crv: publicJwk.crv, x: publicJwk.x, y: publicJwk.y },
                { name: 'ECDSA', namedCurve: 'P-256' },
                false,
                ['verify']
            );
            const transcript = buildSignatureTranscript(fields);
            const sigBytes = base64ToBytes(signatureB64);
            return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sigBytes, transcript);
        } catch {
            return false;
        }
    }

    // ---- deterministic keyed PRNG for sparse Fisher-Yates pixel scattering ----

    function createScatterPrng(seedBytes) {
        // ChaCha20 block generator (RFC 8439) keyed with 256-bit HKDF scatterSeed
        const keyWords = new Uint32Array(8);
        for (let i = 0; i < 8; i++) {
            keyWords[i] =
                (seedBytes[i * 4] |
                    (seedBytes[i * 4 + 1] << 8) |
                    (seedBytes[i * 4 + 2] << 16) |
                    (seedBytes[i * 4 + 3] << 24)) >>> 0;
        }

        let counter = 0;
        let blockWords = new Uint32Array(16);
        let wordIndex = 16;

        function rotl(v, n) {
            return ((v << n) | (v >>> (32 - n))) >>> 0;
        }

        function quarterRound(s, a, b, c, d) {
            s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 16);
            s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 12);
            s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 8);
            s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 7);
        }

        function refill() {
            const init = new Uint32Array(16);
            init[0] = 0x61707865; init[1] = 0x3320646e; init[2] = 0x79622d32; init[3] = 0x6b206574;
            for (let i = 0; i < 8; i++) init[4 + i] = keyWords[i];
            init[12] = counter >>> 0;
            init[13] = 0x57535052;
            init[14] = 0x00000003;
            init[15] = 0;
            counter = (counter + 1) >>> 0;

            const work = new Uint32Array(init);
            for (let r = 0; r < 10; r++) {
                quarterRound(work, 0, 4, 8, 12);
                quarterRound(work, 1, 5, 9, 13);
                quarterRound(work, 2, 6, 10, 14);
                quarterRound(work, 3, 7, 11, 15);
                quarterRound(work, 0, 5, 10, 15);
                quarterRound(work, 1, 6, 11, 12);
                quarterRound(work, 2, 7, 8, 13);
                quarterRound(work, 3, 4, 9, 14);
            }
            for (let i = 0; i < 16; i++) {
                blockWords[i] = (work[i] + init[i]) >>> 0;
            }
            wordIndex = 0;
        }

        function nextUint32() {
            if (wordIndex >= 16) refill();
            return blockWords[wordIndex++];
        }

        // Unbiased rejection sampling in [0, bound)
        function nextBelow(bound) {
            if (bound <= 1) return 0;
            const threshold = (0x100000000 - bound) % bound;
            while (true) {
                const r = nextUint32();
                if (r >= threshold) return r % bound;
            }
        }

        return { nextBelow };
    }

    // ---- bit-level RGBA buffer helpers (RGB channels only) ----

    function bitToIndex(bit) {
        return Math.floor(bit / 3) * 4 + (bit % 3);
    }

    function writeBytesSequential(pixels, bitOffset, bytes) {
        let bit = bitOffset;
        let modified = 0;
        for (let i = 0; i < bytes.length; i++) {
            const b = bytes[i];
            for (let k = 7; k >= 0; k--, bit++) {
                const idx = bitToIndex(bit);
                const nextVal = (pixels[idx] & 0xfe) | ((b >> k) & 1);
                if (pixels[idx] !== nextVal) {
                    pixels[idx] = nextVal;
                    modified += 1;
                }
            }
        }
        return modified;
    }

    function readBytesSequential(pixels, bitOffset, count) {
        const out = new Uint8Array(count);
        let bit = bitOffset;
        for (let i = 0; i < count; i++) {
            let v = 0;
            for (let k = 0; k < 8; k++, bit++) {
                v = (v << 1) | (pixels[bitToIndex(bit)] & 1);
            }
            out[i] = v;
        }
        return out;
    }

    function writeBytesScattered(pixels, startBit, totalRgbBits, bytes, scatterSeed) {
        const availableSlots = totalRgbBits - startBit;
        const neededBits = bytes.length * 8;
        if (neededBits > availableSlots) {
            throw new WhisprError('CAPACITY_EXCEEDED', 'Message is too long for this image. Use a larger image or a shorter message.');
        }

        const prng = createScatterPrng(scatterSeed);
        const swaps = new Map();
        let bitPos = 0;
        let modified = 0;

        for (let i = 0; i < bytes.length; i++) {
            const b = bytes[i];
            for (let k = 7; k >= 0; k--, bitPos++) {
                const j = bitPos + prng.nextBelow(availableSlots - bitPos);
                const valI = swaps.has(bitPos) ? swaps.get(bitPos) : bitPos;
                const valJ = swaps.has(j) ? swaps.get(j) : j;
                swaps.set(j, valI);
                swaps.delete(bitPos);

                const idx = bitToIndex(startBit + valJ);
                const nextVal = (pixels[idx] & 0xfe) | ((b >> k) & 1);
                if (pixels[idx] !== nextVal) {
                    pixels[idx] = nextVal;
                    modified += 1;
                }
            }
        }
        return modified;
    }

    function readBytesScattered(pixels, startBit, totalRgbBits, count, scatterSeed) {
        const availableSlots = totalRgbBits - startBit;
        const neededBits = count * 8;
        if (neededBits > availableSlots) {
            throw new WhisprError('NO_MESSAGE', 'No hidden Whispr message was found in this image.');
        }

        const prng = createScatterPrng(scatterSeed);
        const swaps = new Map();
        const out = new Uint8Array(count);
        let bitPos = 0;

        for (let i = 0; i < count; i++) {
            let v = 0;
            for (let k = 0; k < 8; k++, bitPos++) {
                const j = bitPos + prng.nextBelow(availableSlots - bitPos);
                const valI = swaps.has(bitPos) ? swaps.get(bitPos) : bitPos;
                const valJ = swaps.has(j) ? swaps.get(j) : j;
                swaps.set(j, valI);
                swaps.delete(bitPos);

                const idx = bitToIndex(startBit + valJ);
                v = (v << 1) | (pixels[idx] & 1);
            }
            out[i] = v;
        }
        return out;
    }

    function pixelCapacity(pixels) {
        return Math.max(0, Math.floor(((pixels.length / 4) * 3) / 8) - HEADER_BYTES);
    }

    function readUint32(bytes) {
        return ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
    }

    function writeUint32(value) {
        return new Uint8Array([(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255]);
    }

    function legacyChecksum(data) {
        let sum = 0;
        for (let i = 0; i < data.length; i++) sum = (sum + data[i]) % 0xffffffff;
        return sum;
    }

    /** Capacity in bytes of the payload (after the 8 byte header) for an image. */
    function capacityBytes(width, height) {
        if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
            return 0;
        }
        const totalBits = width * height * 3;
        if (!Number.isSafeInteger(totalBits)) {
            return 0;
        }
        return Math.max(0, Math.floor(totalBits / 8) - HEADER_BYTES);
    }

    /** Exact or estimated payload size needed for a message (v2 or v3). */
    function requiredBytes(message, options) {
        assertValidMessage(message);
        const opts = options || {};
        const version = opts.formatVersion === 2 ? 2 : FORMAT_VERSION;
        const msgBytes = new TextEncoder().encode(message).length;
        if (version === 2) {
            return msgBytes + V2_PAYLOAD_OVERHEAD;
        }
        let extra = 0;
        if (opts.attachment || opts.signingKey || opts.expiresAt) {
            extra += 64;
            if (opts.signingKey) extra += 340;
            if (opts.attachment && opts.attachment.data) {
                extra += Math.ceil(opts.attachment.data.length * 1.35) + (opts.attachment.name ? opts.attachment.name.length : 0) + 64;
            }
        }
        return msgBytes + V3_PAYLOAD_OVERHEAD + extra;
    }

    /**
     * Validates binary image magic bytes (PNG or JPEG) and rejects PNG
     * decompression bombs before the browser decodes the full image.
     */
    function inspectImageHeader(bytes, options) {
        const opts = options || {};
        const maxPixels = Number.isInteger(opts.maxPixels) && opts.maxPixels > 0 ? opts.maxPixels : DEFAULT_MAX_PIXELS;
        const maxDimension = Number.isInteger(opts.maxDimension) && opts.maxDimension > 0 ? opts.maxDimension : DEFAULT_MAX_DIMENSION;
        const maxPngBytes = Number.isInteger(opts.maxPngBytes) && opts.maxPngBytes > 0 ? opts.maxPngBytes : DEFAULT_MAX_PNG_BYTES;
        const maxJpegBytes = Number.isInteger(opts.maxJpegBytes) && opts.maxJpegBytes > 0 ? opts.maxJpegBytes : DEFAULT_MAX_JPEG_BYTES;
        const hasFileSize = typeof opts.fileSize === 'number' && Number.isFinite(opts.fileSize);

        const view = bytes instanceof Uint8Array
            ? bytes
            : (bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : null);

        if (!view || view.length < 3) {
            throw new WhisprError('INVALID_IMAGE', 'Unsupported or invalid image file. Please select a valid PNG or JPEG image.');
        }

        const isPng = view.length >= PNG_SIGNATURE.length && PNG_SIGNATURE.every((b, i) => view[i] === b);
        if (isPng) {
            if (hasFileSize && opts.fileSize > maxPngBytes) {
                const limitMb = Math.round(maxPngBytes / (1024 * 1024));
                throw new WhisprError('FILE_TOO_LARGE', `PNG file is too large. Maximum supported PNG size is ${limitMb} MB.`);
            }
            if (view.length < 24 || !PNG_IHDR.every((b, i) => view[12 + i] === b)) {
                throw new WhisprError('INVALID_IMAGE', 'The PNG file header is corrupted or incomplete.');
            }
            const width = readUint32(view.subarray(16, 20));
            const height = readUint32(view.subarray(20, 24));
            if (width === 0 || height === 0) {
                throw new WhisprError('INVALID_IMAGE', 'The PNG image has invalid dimensions.');
            }
            if (width > maxDimension || height > maxDimension || width * height > maxPixels) {
                throw new WhisprError(
                    'IMAGE_TOO_LARGE',
                    `Image dimensions (${width}x${height}) exceed safety limits.`
                );
            }
            return { type: 'image/png', width, height };
        }

        if (view[0] === 0xff && view[1] === 0xd8 && view[2] === 0xff) {
            if (hasFileSize && opts.fileSize > maxJpegBytes) {
                const limitMb = Math.round(maxJpegBytes / (1024 * 1024));
                throw new WhisprError('FILE_TOO_LARGE', `JPEG file is too large. Maximum supported JPEG size is ${limitMb} MB.`);
            }
            return { type: 'image/jpeg', width: null, height: null };
        }

        throw new WhisprError('INVALID_IMAGE', 'Unsupported or invalid image file. Please select a valid PNG or JPEG image.');
    }

    /**
     * Inspects an RGBA buffer's embedded header without running KDF/decryption.
     * Useful for showing format version, password requirement, and flags upfront.
     */
    function inspectPayload(pixels) {
        assertValidPixels(pixels);
        const totalRgbBits = (pixels.length / 4) * 3;
        if (totalRgbBits < 64) {
            return { found: false };
        }

        const head = readBytesSequential(pixels, 0, 4);
        const hasMagic = MAGIC.every((m, i) => head[i] === m);

        if (hasMagic) {
            const length = readUint32(readBytesSequential(pixels, 32, 4));
            const capacity = pixelCapacity(pixels);
            if (length < V2_PAYLOAD_OVERHEAD || length > capacity) {
                return { found: false };
            }
            const version = readBytesSequential(pixels, 64, 1)[0];
            if (version === 3) {
                if (length < V3_PAYLOAD_OVERHEAD || totalRgbBits < V3_TOTAL_PREFIX_BYTES * 8) {
                    return { found: false };
                }
                const meta = readBytesSequential(pixels, 64, 3);
                const flags = meta[1];
                const kdfTier = meta[2];
                if ((flags & ~V3_KNOWN_FLAGS) !== 0 || !Object.prototype.hasOwnProperty.call(KDF_TIERS, kdfTier)) {
                    return { found: false };
                }
                return {
                    found: true,
                    version: 3,
                    payloadBytes: length,
                    passwordRequired: (flags & FLAG_PASSWORD) !== 0,
                    scattered: (flags & FLAG_SCATTERED) !== 0,
                    compressed: (flags & FLAG_COMPRESSED) !== 0,
                    signed: (flags & FLAG_SIGNED) !== 0,
                    envelope: (flags & FLAG_ENVELOPE) !== 0,
                    kdfTier,
                    kdfIterations: KDF_TIERS[kdfTier]
                };
            }
            if (version === 2) {
                const flags = readBytesSequential(pixels, 72, 1)[0];
                if ((flags & ~FLAG_PASSWORD) !== 0) {
                    return { found: false };
                }
                return {
                    found: true,
                    version: 2,
                    payloadBytes: length,
                    passwordRequired: (flags & FLAG_PASSWORD) !== 0,
                    scattered: false,
                    compressed: false,
                    signed: false,
                    envelope: false,
                    kdfTier: 0,
                    kdfIterations: PBKDF2_ITERATIONS
                };
            }
            return { found: false };
        }

        // Check legacy v1 header
        const length = readUint32(head);
        if (length > IV_LEN + TAG_LEN && length <= pixelCapacity(pixels)) {
            const expected = readUint32(readBytesSequential(pixels, 32, 4));
            const data = readBytesSequential(pixels, 64, length);
            if (legacyChecksum(data) === expected) {
                return {
                    found: true,
                    version: 1,
                    payloadBytes: length,
                    passwordRequired: null,
                    scattered: false,
                    compressed: false,
                    signed: false,
                    envelope: false,
                    kdfTier: null,
                    kdfIterations: LEGACY_ITERATIONS
                };
            }
        }
        return { found: false };
    }

    // ---- policy validation ----

    function enforceEncodePolicy(password, policy) {
        if (!policy) return;
        if (policy.requirePassword && !password) {
            throw new WhisprError('POLICY_VIOLATION', 'Security policy requires a password. Passwordless encoding is disabled.');
        }
        if (password && Number.isInteger(policy.minPasswordLength) && policy.minPasswordLength > 0) {
            if (password.length < policy.minPasswordLength) {
                throw new WhisprError(
                    'POLICY_VIOLATION',
                    `Security policy requires a password of at least ${policy.minPasswordLength} characters.`
                );
            }
        }
    }

    // ---- v2 / v1 encryption and decryption ----

    async function encryptV2(message, password) {
        const { subtle, getRandomValues } = getCrypto();
        const salt = getRandomValues(new Uint8Array(SALT_LEN));
        const iv = getRandomValues(new Uint8Array(IV_LEN));
        const messageBytes = new TextEncoder().encode(message);

        try {
            const key = await deriveLegacyKey(password || DEFAULT_PASSPHRASE, salt, PBKDF2_ITERATIONS);
            const ciphertext = new Uint8Array(
                await subtle.encrypt({ name: 'AES-GCM', iv }, key, messageBytes)
            );

            const payload = new Uint8Array(V2_PAYLOAD_OVERHEAD - TAG_LEN + ciphertext.length);
            payload[0] = V2_FORMAT_VERSION;
            payload[1] = password ? FLAG_PASSWORD : 0;
            payload.set(salt, 2);
            payload.set(iv, 2 + SALT_LEN);
            payload.set(ciphertext, 2 + SALT_LEN + IV_LEN);
            return payload;
        } finally {
            zeroBuffer(messageBytes);
        }
    }

    async function decryptV2Payload(payload, password, policy) {
        if (payload.length < V2_PAYLOAD_OVERHEAD || payload[0] !== V2_FORMAT_VERSION) {
            throw new WhisprError('NO_MESSAGE', 'No valid hidden message found in this image.');
        }
        if ((payload[1] & ~FLAG_PASSWORD) !== 0) {
            throw new WhisprError('DECRYPT_FAILED', 'Hidden message header is corrupted or tampered with.');
        }
        const usedPassword = (payload[1] & FLAG_PASSWORD) !== 0;
        if (policy && policy.requirePassword && !usedPassword) {
            throw new WhisprError('POLICY_VIOLATION', 'Security policy blocks opening passwordless messages.');
        }
        if (usedPassword && !password) {
            throw new WhisprError('PASSWORD_REQUIRED', 'This message is protected by a password. Enter it and try again.');
        }
        const salt = payload.slice(2, 2 + SALT_LEN);
        const iv = payload.slice(2 + SALT_LEN, 2 + SALT_LEN + IV_LEN);
        const ciphertext = payload.slice(2 + SALT_LEN + IV_LEN);
        const message = await aesDecryptLegacy(ciphertext, iv, salt, PBKDF2_ITERATIONS, password || DEFAULT_PASSPHRASE, usedPassword);
        return {
            message,
            metadata: {
                version: 2,
                passwordProtected: usedPassword,
                aadAuthenticated: false,
                scattered: false,
                compressed: false,
                kdfIterations: PBKDF2_ITERATIONS,
                signed: false,
                signatureValid: null,
                signerFingerprint: null,
                signerTrusted: null,
                expiresAt: null,
                expired: false,
                attachment: null
            }
        };
    }

    async function decryptLegacyV1(data, password, policy) {
        if (policy && policy.requirePassword && !password) {
            throw new WhisprError('POLICY_VIOLATION', 'Security policy requires a password to decode messages.');
        }
        const iv = data.slice(0, IV_LEN);
        const ciphertext = data.slice(IV_LEN);
        const salt = new TextEncoder().encode(LEGACY_SALT);
        const message = await aesDecryptLegacy(ciphertext, iv, salt, LEGACY_ITERATIONS, password || DEFAULT_PASSPHRASE, Boolean(password));
        return {
            message,
            metadata: {
                version: 1,
                passwordProtected: Boolean(password),
                aadAuthenticated: false,
                scattered: false,
                compressed: false,
                kdfIterations: LEGACY_ITERATIONS,
                signed: false,
                signatureValid: null,
                signerFingerprint: null,
                signerTrusted: null,
                expiresAt: null,
                expired: false,
                attachment: null
            }
        };
    }

    async function aesDecryptLegacy(ciphertext, iv, salt, iterations, passphrase, usedPassword) {
        const { subtle } = getCrypto();
        let plainBytes = null;
        try {
            const key = await deriveLegacyKey(passphrase, salt, iterations);
            const plain = await subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
            plainBytes = new Uint8Array(plain);
            return new TextDecoder('utf-8', { fatal: true }).decode(plainBytes);
        } catch {
            throw new WhisprError(
                'DECRYPT_FAILED',
                usedPassword
                    ? 'Decryption failed. Check the password, and make sure the image has not been edited or recompressed.'
                    : 'Decryption failed. The message may need a password, or the image was edited or recompressed.'
            );
        } finally {
            zeroBuffer(plainBytes);
        }
    }

    // ---- v3 encryption and decryption ----

    async function encodeV3(pixels, message, password, opts) {
        const { subtle, getRandomValues } = getCrypto();
        const kdfTier = resolveKdfTier(opts.kdfTier);
        const iterations = KDF_TIERS[kdfTier];
        const scattered = opts.scattered !== false;
        const useCompression = Boolean(opts.compress);
        const expiresAt = opts.expiresAt ? Number(opts.expiresAt) : null;
        if (expiresAt !== null && (!Number.isFinite(expiresAt) || expiresAt <= 0)) {
            throw new WhisprError('INVALID_INPUT', 'Invalid expiration timestamp.');
        }

        const salt = getRandomValues(new Uint8Array(SALT_LEN));
        const iv = getRandomValues(new Uint8Array(IV_LEN));

        let flags = 0;
        if (password) flags |= FLAG_PASSWORD;
        if (scattered) flags |= FLAG_SCATTERED;

        const hasEnvelopeFeatures = Boolean(opts.signingKey || opts.attachment || expiresAt);
        let plainBytes = null;
        let compressedBytes = null;
        let scatterSeed = null;

        try {
            if (hasEnvelopeFeatures) {
                flags |= FLAG_ENVELOPE;
                let attachmentObj = null;
                if (opts.attachment) {
                    if (!(opts.attachment.data instanceof Uint8Array)) {
                        throw new WhisprError('INVALID_INPUT', 'Attachment data must be a Uint8Array.');
                    }
                    attachmentObj = {
                        n: String(opts.attachment.name || 'attachment.bin').slice(0, 128),
                        t: String(opts.attachment.type || 'application/octet-stream').slice(0, 128),
                        d: bytesToBase64(opts.attachment.data)
                    };
                }

                const envelope = {
                    m: message,
                    f: attachmentObj,
                    exp: expiresAt
                };

                if (opts.signingKey) {
                    if (!opts.signingKey.privateJwk || !opts.signingKey.publicJwk) {
                        throw new WhisprError('INVALID_INPUT', 'Signing key must contain publicJwk and privateJwk.');
                    }
                    flags |= FLAG_SIGNED;
                    const sig = await signEnvelope(opts.signingKey.privateJwk, {
                        m: message,
                        f: attachmentObj,
                        exp: expiresAt,
                        salt: bytesToBase64(salt),
                        iv: bytesToBase64(iv)
                    });
                    envelope.pub = {
                        kty: opts.signingKey.publicJwk.kty,
                        crv: opts.signingKey.publicJwk.crv,
                        x: opts.signingKey.publicJwk.x,
                        y: opts.signingKey.publicJwk.y
                    };
                    envelope.sig = sig;
                }

                plainBytes = new TextEncoder().encode(JSON.stringify(envelope));
            } else {
                plainBytes = new TextEncoder().encode(message);
            }

            let dataToEncrypt = plainBytes;
            if (useCompression && plainBytes.length >= 48) {
                compressedBytes = await compressBytes(plainBytes);
                if (compressedBytes && compressedBytes.length < plainBytes.length) {
                    flags |= FLAG_COMPRESSED;
                    dataToEncrypt = compressedBytes;
                }
            }

            const payloadLength = V3_PAYLOAD_OVERHEAD + dataToEncrypt.length;
            const available = pixelCapacity(pixels);
            if (payloadLength > available || payloadLength > MAX_UINT32) {
                throw new WhisprError('CAPACITY_EXCEEDED', 'Message is too long for this image. Use a larger image or a shorter message.');
            }

            // Build 39-byte authenticated prefix (MAGIC + length + version + flags + kdfTier + salt + iv)
            const prefix = new Uint8Array(V3_TOTAL_PREFIX_BYTES);
            prefix.set(MAGIC, 0);
            prefix.set(writeUint32(payloadLength), 4);
            prefix[8] = FORMAT_VERSION;
            prefix[9] = flags;
            prefix[10] = kdfTier;
            prefix.set(salt, 11);
            prefix.set(iv, 11 + SALT_LEN);

            const derived = await deriveV3Keys(password || DEFAULT_PASSPHRASE, salt, iterations);
            scatterSeed = derived.scatterSeed;

            const ciphertext = new Uint8Array(
                await subtle.encrypt(
                    { name: 'AES-GCM', iv, additionalData: prefix },
                    derived.aesKey,
                    dataToEncrypt
                )
            );

            const totalRgbBits = (pixels.length / 4) * 3;
            let modifiedBits = writeBytesSequential(pixels, 0, prefix);
            if (scattered) {
                modifiedBits += writeBytesScattered(pixels, V3_TOTAL_PREFIX_BYTES * 8, totalRgbBits, ciphertext, scatterSeed);
            } else {
                modifiedBits += writeBytesSequential(pixels, V3_TOTAL_PREFIX_BYTES * 8, ciphertext);
            }

            return {
                version: 3,
                payloadBytes: payloadLength,
                totalBytesEmbedded: HEADER_BYTES + payloadLength,
                capacityBytes: available,
                compressed: (flags & FLAG_COMPRESSED) !== 0,
                scattered,
                signed: (flags & FLAG_SIGNED) !== 0,
                kdfTier,
                kdfIterations: iterations,
                modifiedBits,
                totalRgbBits,
                modifiedRatio: totalRgbBits > 0 ? modifiedBits / totalRgbBits : 0
            };
        } finally {
            zeroBuffer(plainBytes);
            zeroBuffer(compressedBytes);
            zeroBuffer(scatterSeed);
        }
    }

    async function decodeV3(pixels, payloadLength, password, opts) {
        const { subtle } = getCrypto();
        const policy = opts.policy || null;
        const totalRgbBits = (pixels.length / 4) * 3;

        if (payloadLength < V3_PAYLOAD_OVERHEAD || totalRgbBits < V3_TOTAL_PREFIX_BYTES * 8) {
            throw new WhisprError('NO_MESSAGE', 'No valid hidden message found in this image.');
        }

        const prefix = readBytesSequential(pixels, 0, V3_TOTAL_PREFIX_BYTES);
        const flags = prefix[9];
        const kdfTier = prefix[10];

        if ((flags & ~V3_KNOWN_FLAGS) !== 0) {
            throw new WhisprError('DECRYPT_FAILED', 'Hidden message header is corrupted or tampered with.');
        }
        if (!Object.prototype.hasOwnProperty.call(KDF_TIERS, kdfTier)) {
            throw new WhisprError('DECRYPT_FAILED', 'Unsupported KDF configuration in message header.');
        }

        const usedPassword = (flags & FLAG_PASSWORD) !== 0;
        const scattered = (flags & FLAG_SCATTERED) !== 0;
        const compressed = (flags & FLAG_COMPRESSED) !== 0;
        const signed = (flags & FLAG_SIGNED) !== 0;
        const isEnvelope = (flags & FLAG_ENVELOPE) !== 0;
        const iterations = KDF_TIERS[kdfTier];

        if (policy && policy.requirePassword && !usedPassword) {
            throw new WhisprError('POLICY_VIOLATION', 'Security policy blocks opening passwordless messages.');
        }
        if (usedPassword && !password) {
            throw new WhisprError('PASSWORD_REQUIRED', 'This message is protected by a password. Enter it and try again.');
        }

        const salt = prefix.slice(11, 11 + SALT_LEN);
        const iv = prefix.slice(11 + SALT_LEN, 11 + SALT_LEN + IV_LEN);
        const ciphertextLen = payloadLength - V3_PREFIX_AFTER_HEADER;

        let scatterSeed = null;
        let decryptedBytes = null;
        let plainBytes = null;

        try {
            const derived = await deriveV3Keys(password || DEFAULT_PASSPHRASE, salt, iterations);
            scatterSeed = derived.scatterSeed;

            const ciphertext = scattered
                ? readBytesScattered(pixels, V3_TOTAL_PREFIX_BYTES * 8, totalRgbBits, ciphertextLen, scatterSeed)
                : readBytesSequential(pixels, V3_TOTAL_PREFIX_BYTES * 8, ciphertextLen);

            const plainBuf = await subtle.decrypt(
                { name: 'AES-GCM', iv, additionalData: prefix },
                derived.aesKey,
                ciphertext
            );
            decryptedBytes = new Uint8Array(plainBuf);
            plainBytes = compressed ? await decompressBytes(decryptedBytes) : decryptedBytes;

            const text = new TextDecoder('utf-8', { fatal: true }).decode(plainBytes);

            let message = text;
            let attachment = null;
            let expiresAt = null;
            let expired = false;
            let signatureValid = null;
            let signerFingerprint = null;
            let signerTrusted = null;
            let signerPublicJwk = null;

            if (isEnvelope) {
                let parsed;
                try {
                    parsed = JSON.parse(text);
                } catch {
                    throw new WhisprError('DECRYPT_FAILED', 'Decrypted envelope payload is malformed.');
                }
                if (!parsed || typeof parsed.m !== 'string') {
                    throw new WhisprError('DECRYPT_FAILED', 'Decrypted envelope payload is missing message text.');
                }
                message = parsed.m;
                if (parsed.f && typeof parsed.f.d === 'string') {
                    attachment = {
                        name: String(parsed.f.n || 'attachment.bin'),
                        type: String(parsed.f.t || 'application/octet-stream'),
                        data: base64ToBytes(parsed.f.d)
                    };
                }
                if (parsed.exp) {
                    expiresAt = Number(parsed.exp);
                    expired = Date.now() > expiresAt;
                    if (expired && policy && policy.enforceExpiration) {
                        throw new WhisprError('MESSAGE_EXPIRED', 'This hidden message has expired according to its security policy.');
                    }
                }
                if (signed) {
                    if (!parsed.pub || typeof parsed.sig !== 'string') {
                        signatureValid = false;
                    } else {
                        signerPublicJwk = parsed.pub;
                        signerFingerprint = await publicKeyFingerprint(parsed.pub);
                        signatureValid = await verifyEnvelopeSignature(parsed.pub, parsed.sig, {
                            m: parsed.m,
                            f: parsed.f || null,
                            exp: parsed.exp || null,
                            salt: bytesToBase64(salt),
                            iv: bytesToBase64(iv)
                        });
                        if (opts.expectedSignerJwk) {
                            const expectedFp = await publicKeyFingerprint(opts.expectedSignerJwk);
                            signerTrusted = Boolean(signatureValid && expectedFp === signerFingerprint);
                        } else if (Array.isArray(opts.trustedFingerprints) && opts.trustedFingerprints.length > 0) {
                            signerTrusted = Boolean(signatureValid && opts.trustedFingerprints.includes(signerFingerprint));
                        }
                    }
                }
            }

            return {
                message,
                metadata: {
                    version: 3,
                    passwordProtected: usedPassword,
                    aadAuthenticated: true,
                    scattered,
                    compressed,
                    kdfTier,
                    kdfIterations: iterations,
                    signed,
                    signatureValid,
                    signerFingerprint,
                    signerPublicJwk,
                    signerTrusted,
                    expiresAt,
                    expired,
                    attachment
                }
            };
        } catch (err) {
            if (err instanceof WhisprError) throw err;
            throw new WhisprError(
                'DECRYPT_FAILED',
                usedPassword
                    ? 'Decryption failed. Check the password, and make sure the image has not been edited or recompressed.'
                    : 'Decryption failed. The message may need a password, or the image was edited or recompressed.'
            );
        } finally {
            zeroBuffer(scatterSeed);
            zeroBuffer(decryptedBytes);
            if (plainBytes !== decryptedBytes) zeroBuffer(plainBytes);
        }
    }

    // ---- public API ----

    /**
     * Encrypts `message` and embeds it into `pixels` (RGBA, modified in place).
     * Defaults to v3 authenticated format (AAD + key-scattered LSB).
     * Pass `{ formatVersion: 2 }` to emit a legacy v2 image.
     */
    async function encode(pixels, message, password, options) {
        assertValidPixels(pixels);
        assertValidMessage(message);
        const normalizedPassword = normalizePassword(password);
        const opts = options || {};
        enforceEncodePolicy(normalizedPassword, opts.policy);

        if (opts.formatVersion === 2) {
            const needed = requiredBytes(message, { formatVersion: 2 });
            const available = pixelCapacity(pixels);
            if (needed > available || needed > MAX_UINT32) {
                throw new WhisprError('CAPACITY_EXCEEDED', 'Message is too long for this image. Use a larger image or a shorter message.');
            }
            const payload = await encryptV2(message, normalizedPassword);
            if (payload.length > available || payload.length > MAX_UINT32) {
                throw new WhisprError('CAPACITY_EXCEEDED', 'Message is too long for this image. Use a larger image or a shorter message.');
            }
            let modifiedBits = writeBytesSequential(pixels, 0, new Uint8Array(MAGIC));
            modifiedBits += writeBytesSequential(pixels, 32, writeUint32(payload.length));
            modifiedBits += writeBytesSequential(pixels, 64, payload);
            const totalRgbBits = (pixels.length / 4) * 3;
            return {
                version: 2,
                payloadBytes: payload.length,
                totalBytesEmbedded: HEADER_BYTES + payload.length,
                capacityBytes: available,
                compressed: false,
                scattered: false,
                signed: false,
                kdfTier: 0,
                kdfIterations: PBKDF2_ITERATIONS,
                modifiedBits,
                totalRgbBits,
                modifiedRatio: totalRgbBits > 0 ? modifiedBits / totalRgbBits : 0
            };
        }

        // Fast-path pre-check when compression is off
        if (!opts.compress) {
            const roughMin = new TextEncoder().encode(message).length + V3_PAYLOAD_OVERHEAD;
            const available = pixelCapacity(pixels);
            if (roughMin > available || roughMin > MAX_UINT32) {
                throw new WhisprError('CAPACITY_EXCEEDED', 'Message is too long for this image. Use a larger image or a shorter message.');
            }
        }

        return encodeV3(pixels, message, normalizedPassword, opts);
    }

    /**
     * Extracts and decrypts a message along with verification metadata (v3, v2, or v1).
     */
    async function decodeDetailed(pixels, password, options) {
        assertValidPixels(pixels);
        const normalizedPassword = normalizePassword(password);
        const opts = options || {};

        const noMessage = () => new WhisprError('NO_MESSAGE', 'No hidden Whispr message was found in this image.');
        if ((pixels.length / 4) * 3 < 64) throw noMessage();

        const head = readBytesSequential(pixels, 0, 4);
        const hasMagic = MAGIC.every((m, i) => head[i] === m);

        if (hasMagic) {
            const length = readUint32(readBytesSequential(pixels, 32, 4));
            if (length < V2_PAYLOAD_OVERHEAD || length > pixelCapacity(pixels)) throw noMessage();
            const version = readBytesSequential(pixels, 64, 1)[0];
            if (version === FORMAT_VERSION) {
                return decodeV3(pixels, length, normalizedPassword, opts);
            }
            if (version === V2_FORMAT_VERSION) {
                return decryptV2Payload(readBytesSequential(pixels, 64, length), normalizedPassword, opts.policy);
            }
            throw noMessage();
        }

        // Legacy v1 images: length, additive checksum, then iv + ciphertext.
        const length = readUint32(head);
        if (length <= IV_LEN + TAG_LEN || length > pixelCapacity(pixels)) throw noMessage();
        const expected = readUint32(readBytesSequential(pixels, 32, 4));
        const data = readBytesSequential(pixels, 64, length);
        if (legacyChecksum(data) !== expected) throw noMessage();
        return decryptLegacyV1(data, normalizedPassword, opts.policy);
    }

    /** Extracts and decrypts a message string from `pixels` (RGBA). */
    async function decode(pixels, password, options) {
        const result = await decodeDetailed(pixels, password, options);
        return result.message;
    }

    return {
        WhisprError,
        FORMAT_VERSION,
        PBKDF2_ITERATIONS,
        KDF_TIERS,
        LIMITS,
        capacityBytes,
        requiredBytes,
        inspectImageHeader,
        inspectPayload,
        generateIdentityKeyPair,
        publicKeyFingerprint,
        encode,
        decode,
        decodeDetailed,
        // exported for tests
        _internals: {
            writeBytes: writeBytesSequential,
            readBytes: readBytesSequential,
            legacyChecksum,
            LEGACY_SALT,
            LEGACY_ITERATIONS,
            DEFAULT_PASSPHRASE,
            V3_TOTAL_PREFIX_BYTES
        }
    };
});
