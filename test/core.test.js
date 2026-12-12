'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const Core = require('../whispr-web/whispr-core.js');
const { writeBytes, legacyChecksum, LEGACY_SALT, LEGACY_ITERATIONS, DEFAULT_PASSPHRASE } = Core._internals;

function makePixels(width, height, alpha = 255) {
    const px = new Uint8ClampedArray(width * height * 4);
    for (let i = 0; i < px.length; i += 4) {
        px[i] = (i * 7) & 255;
        px[i + 1] = (i * 13) & 255;
        px[i + 2] = (i * 29) & 255;
        px[i + 3] = alpha;
    }
    return px;
}

function makePngHeader(width, height) {
    const header = new Uint8Array(24);
    header.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
    header.set([0x00, 0x00, 0x00, 0x0d], 8);
    header.set([0x49, 0x48, 0x44, 0x52], 12); // "IHDR"
    header[16] = (width >>> 24) & 255;
    header[17] = (width >>> 16) & 255;
    header[18] = (width >>> 8) & 255;
    header[19] = width & 255;
    header[20] = (height >>> 24) & 255;
    header[21] = (height >>> 16) & 255;
    header[22] = (height >>> 8) & 255;
    header[23] = height & 255;
    return header;
}

test('v3 round trip with password and key-scattered LSB', async () => {
    const px = makePixels(64, 64);
    const stats = await Core.encode(px, 'meet at noon', 'correct horse');
    assert.equal(stats.version, 3);
    assert.equal(stats.scattered, true);
    const res = await Core.decodeDetailed(px, 'correct horse');
    assert.equal(res.message, 'meet at noon');
    assert.equal(res.metadata.version, 3);
    assert.equal(res.metadata.aadAuthenticated, true);
    assert.equal(res.metadata.scattered, true);
});

test('v3 round trip without a password', async () => {
    const px = makePixels(64, 64);
    await Core.encode(px, 'no password here');
    assert.equal(await Core.decode(px, ''), 'no password here');
});

test('v3 round trip with compression, attachment, expiration, and ECDSA P-256 signature', async () => {
    const px = makePixels(160, 160);
    const sender = await Core.generateIdentityKeyPair();
    const other = await Core.generateIdentityKeyPair();
    const longMsg = 'Enterprise secret payload. '.repeat(25);
    const attachmentBytes = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    const expiresAt = Date.now() + 60000;

    const stats = await Core.encode(px, longMsg, 'enterprise-passphrase-2026', {
        compress: true,
        scattered: true,
        signingKey: sender,
        expiresAt,
        attachment: { name: 'key.bin', type: 'application/octet-stream', data: attachmentBytes }
    });
    assert.equal(stats.compressed, true);
    assert.equal(stats.signed, true);

    const inspected = Core.inspectPayload(px);
    assert.equal(inspected.found, true);
    assert.equal(inspected.version, 3);
    assert.equal(inspected.passwordRequired, true);
    assert.equal(inspected.scattered, true);
    assert.equal(inspected.compressed, true);
    assert.equal(inspected.signed, true);

    const decoded = await Core.decodeDetailed(px, 'enterprise-passphrase-2026', {
        expectedSignerJwk: sender.publicJwk,
        policy: { requirePassword: true, enforceExpiration: true }
    });
    assert.equal(decoded.message, longMsg);
    assert.equal(decoded.metadata.signatureValid, true);
    assert.equal(decoded.metadata.signerTrusted, true);
    assert.equal(decoded.metadata.signerFingerprint, sender.fingerprint);
    assert.equal(decoded.metadata.expired, false);
    assert.equal(decoded.metadata.attachment.name, 'key.bin');
    assert.deepEqual(Array.from(decoded.metadata.attachment.data), Array.from(attachmentBytes));

    // Checking against a different expected signer marks signerTrusted as false
    const wrongExpected = await Core.decodeDetailed(px, 'enterprise-passphrase-2026', {
        expectedSignerJwk: other.publicJwk
    });
    assert.equal(wrongExpected.metadata.signatureValid, true);
    assert.equal(wrongExpected.metadata.signerTrusted, false);
});

test('v3 AAD detects tampering with header flag bits and kdfTier', async () => {
    const px = makePixels(64, 64);
    await Core.encode(px, 'aad protected', 'strong-pw', { scattered: false });
    // Flip FLAG_PASSWORD bit in v3 header (byte 9 = bit offset 72, LSB is bit 79)
    const flagLsbIndex = Math.floor(79 / 3) * 4 + (79 % 3);
    px[flagLsbIndex] ^= 1;
    await assert.rejects(() => Core.decode(px, 'strong-pw'), { code: 'DECRYPT_FAILED' });
});

test('v3 policy enforcement blocks passwordless encoding, short passphrases, and expired payloads', async () => {
    const px = makePixels(64, 64);
    await assert.rejects(
        () => Core.encode(px, 'secret', '', { policy: { requirePassword: true } }),
        { code: 'POLICY_VIOLATION' }
    );
    await assert.rejects(
        () => Core.encode(px, 'secret', 'short', { policy: { minPasswordLength: 12 } }),
        { code: 'POLICY_VIOLATION' }
    );

    await Core.encode(px, 'expired msg', 'valid-passphrase-123', { expiresAt: Date.now() - 1000 });
    await assert.rejects(
        () => Core.decodeDetailed(px, 'valid-passphrase-123', { policy: { enforceExpiration: true } }),
        { code: 'MESSAGE_EXPIRED' }
    );
});

test('unicode and multi-line messages survive', async () => {
    const msg = 'héllo wörld 日本語\nsecond line';
    const px = makePixels(80, 80);
    await Core.encode(px, msg, 'pw');
    assert.equal(await Core.decode(px, 'pw'), msg);
});

test('wrong password fails with DECRYPT_FAILED', async () => {
    const px = makePixels(64, 64);
    await Core.encode(px, 'secret', 'right');
    await assert.rejects(() => Core.decode(px, 'wrong'), { code: 'DECRYPT_FAILED' });
});

test('missing password is reported as PASSWORD_REQUIRED', async () => {
    const px = makePixels(64, 64);
    await Core.encode(px, 'secret', 'right');
    await assert.rejects(() => Core.decode(px, ''), { code: 'PASSWORD_REQUIRED' });
});

test('image without a message reports NO_MESSAGE', async () => {
    const clean = makePixels(64, 64);
    assert.equal(Core.inspectPayload(clean).found, false);
    await assert.rejects(() => Core.decode(clean, ''), { code: 'NO_MESSAGE' });
});

test('oversized message fails fast with CAPACITY_EXCEEDED without mutating pixels', async () => {
    const px = makePixels(16, 16);
    const snapshot = Uint8ClampedArray.from(px);
    const started = Date.now();
    await assert.rejects(() => Core.encode(px, 'x'.repeat(500), 'pw'), { code: 'CAPACITY_EXCEEDED' });
    const elapsedMs = Date.now() - started;
    assert.ok(elapsedMs < 150, `expected fail-fast capacity rejection, took ${elapsedMs}ms`);
    assert.deepEqual(Array.from(px), Array.from(snapshot));
});

test('encoding changes only the LSB of R, G and B, never alpha', async () => {
    const before = makePixels(64, 64, 255);
    const after = Uint8ClampedArray.from(before);
    await Core.encode(after, 'lsb only', 'pw');
    for (let i = 0; i < before.length; i++) {
        if (i % 4 === 3) assert.equal(after[i], before[i], 'alpha must not change');
        else assert.ok(Math.abs(after[i] - before[i]) <= 1, 'channel changed by more than 1');
    }
});

test('two encodings of the same message differ (random salt and IV)', async () => {
    const a = makePixels(64, 64);
    const b = makePixels(64, 64);
    await Core.encode(a, 'same', 'pw');
    await Core.encode(b, 'same', 'pw');
    assert.notDeepEqual(Array.from(a), Array.from(b));
});

test('v2 format backward compatibility and reserved flag tamper detection', async () => {
    const px = makePixels(64, 64);
    const stats = await Core.encode(px, 'legacy v2', 'pw', { formatVersion: 2 });
    assert.equal(stats.version, 2);
    assert.equal(await Core.decode(px, 'pw'), 'legacy v2');

    // Flip reserved MSB in v2 flags byte (bit 72)
    const flagMsbIndex = Math.floor(72 / 3) * 4 + (72 % 3);
    px[flagMsbIndex] ^= 1;
    await assert.rejects(() => Core.decode(px, 'pw'), { code: 'DECRYPT_FAILED' });
});

test('invalid inputs are rejected with INVALID_INPUT', async () => {
    await assert.rejects(() => Core.encode(null, 'hi', 'pw'), { code: 'INVALID_INPUT' });
    await assert.rejects(() => Core.encode(new Uint8Array(5), 'hi', 'pw'), { code: 'INVALID_INPUT' });
    await assert.rejects(() => Core.encode(makePixels(32, 32), null, 'pw'), { code: 'INVALID_INPUT' });
    await assert.rejects(() => Core.encode(makePixels(32, 32), 'hi', { bad: true }), { code: 'INVALID_INPUT' });
    await assert.rejects(() => Core.decode(new Uint8Array(3), 'pw'), { code: 'INVALID_INPUT' });
    await assert.rejects(() => Core.decode(makePixels(32, 32), 12345), { code: 'INVALID_INPUT' });
    assert.throws(() => Core.requiredBytes(123), { code: 'INVALID_INPUT' });
});

test('capacityBytes rejects negative, zero, and non-integer dimensions', () => {
    assert.equal(Core.capacityBytes(-10, -10), 0);
    assert.equal(Core.capacityBytes(0, 100), 0);
    assert.equal(Core.capacityBytes(NaN, 100), 0);
    assert.equal(Core.capacityBytes(10.5, 10), 0);
    assert.equal(Core.capacityBytes(Infinity, 10), 0);
});

test('inspectImageHeader validates PNG and JPEG magic bytes, format-aware size limits, and blocks decompression bombs', () => {
    assert.equal(Core.LIMITS.maxPngBytes, 128 * 1024 * 1024);
    assert.equal(Core.LIMITS.maxJpegBytes, 16 * 1024 * 1024);

    const validPng = makePngHeader(800, 600);
    assert.deepEqual(Core.inspectImageHeader(validPng), { type: 'image/png', width: 800, height: 600 });

    // Large lossless PNGs exported from compressed JPEGs (> 4 MB) must be accepted
    assert.deepEqual(
        Core.inspectImageHeader(validPng, { fileSize: 24 * 1024 * 1024 }),
        { type: 'image/png', width: 800, height: 600 }
    );
    assert.throws(
        () => Core.inspectImageHeader(validPng, { fileSize: 129 * 1024 * 1024 }),
        { code: 'FILE_TOO_LARGE' }
    );

    const validJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
    assert.deepEqual(Core.inspectImageHeader(validJpeg), { type: 'image/jpeg', width: null, height: null });
    assert.deepEqual(
        Core.inspectImageHeader(validJpeg, { fileSize: 12 * 1024 * 1024 }),
        { type: 'image/jpeg', width: null, height: null }
    );
    assert.throws(
        () => Core.inspectImageHeader(validJpeg, { fileSize: 17 * 1024 * 1024 }),
        { code: 'FILE_TOO_LARGE' }
    );

    const bombPng = makePngHeader(65535, 65535);
    assert.throws(() => Core.inspectImageHeader(bombPng), { code: 'IMAGE_TOO_LARGE' });

    const fakeSvg = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"></svg>');
    assert.throws(() => Core.inspectImageHeader(fakeSvg), { code: 'INVALID_IMAGE' });
});

test('capacity and requirement helpers agree with encode', async () => {
    const w = 40, h = 40;
    const cap = Core.capacityBytes(w, h);
    const maxChars = cap - Core.requiredBytes('');
    const ok = makePixels(w, h);
    await Core.encode(ok, 'a'.repeat(maxChars), 'pw');
    assert.equal((await Core.decode(ok, 'pw')).length, maxChars);
    await assert.rejects(() => Core.encode(makePixels(w, h), 'a'.repeat(maxChars + 1), 'pw'), { code: 'CAPACITY_EXCEEDED' });
});

test('images embedded by the original v1 format can still be decoded', async () => {
    async function legacyEncode(pixels, message, password) {
        const subtle = globalThis.crypto.subtle;
        const enc = new TextEncoder();
        const material = await subtle.importKey('raw', enc.encode(password || DEFAULT_PASSPHRASE), 'PBKDF2', false, ['deriveKey']);
        const key = await subtle.deriveKey(
            { name: 'PBKDF2', salt: enc.encode(LEGACY_SALT), iterations: LEGACY_ITERATIONS, hash: 'SHA-256' },
            material, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
        );
        const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
        const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(message)));
        const data = new Uint8Array(12 + ct.length);
        data.set(iv, 0);
        data.set(ct, 12);
        const u32 = (n) => new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
        writeBytes(pixels, 0, u32(data.length));
        writeBytes(pixels, 32, u32(legacyChecksum(data)));
        writeBytes(pixels, 64, data);
    }
    const withPw = makePixels(64, 64);
    await legacyEncode(withPw, 'old image', 'oldpw');
    assert.equal(await Core.decode(withPw, 'oldpw'), 'old image');

    const noPw = makePixels(64, 64);
    await legacyEncode(noPw, 'old default', '');
    assert.equal(await Core.decode(noPw, ''), 'old default');
});
