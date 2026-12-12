#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const Core = require('../whispr-web/whispr-core.js');

const WEB_DIR = path.resolve(__dirname, '..', 'whispr-web');

function printUsage() {
    console.log([
        'Whispr Enterprise CLI (Node 20+, zero dependencies)',
        '',
        'Usage:',
        '  node cli/whispr-cli.js keygen                  Generate an ECDSA P-256 sender identity keypair (JSON)',
        '  node cli/whispr-cli.js inspect-image <file>    Validate PNG/JPEG magic bytes and dimensions',
        '  node cli/whispr-cli.js checksums               Generate SHA-256 integrity manifest for whispr-web assets',
        '  node cli/whispr-cli.js self-test               Run a live v3 authenticated + signed + scattered round-trip check'
    ].join('\n'));
}

async function cmdKeygen() {
    const identity = await Core.generateIdentityKeyPair();
    console.log(JSON.stringify(identity, null, 2));
}

function cmdInspectImage(targetPath) {
    if (!targetPath) {
        console.error('Error: missing image file path.');
        process.exit(1);
    }
    const resolved = path.resolve(process.cwd(), targetPath);
    const fd = fs.openSync(resolved, 'r');
    try {
        const buf = Buffer.alloc(32);
        const bytesRead = fs.readSync(fd, buf, 0, 32, 0);
        const info = Core.inspectImageHeader(new Uint8Array(buf.subarray(0, bytesRead)));
        const stat = fs.fstatSync(fd);
        console.log(JSON.stringify({
            file: path.basename(resolved),
            sizeBytes: stat.size,
            ...info,
            capacityBytes: info.width && info.height ? Core.capacityBytes(info.width, info.height) : null
        }, null, 2));
    } finally {
        fs.closeSync(fd);
    }
}

function cmdChecksums() {
    const assets = ['index.html', 'classic.html', 'studio.css', 'styles.css', 'studio.js', 'script.js', 'whispr-core.js', 'whispr-worker.js', 'vercel.json'];
    const manifest = {
        generatedAt: new Date().toISOString(),
        algorithm: 'SHA-256',
        files: {}
    };
    for (const name of assets) {
        const filePath = path.join(WEB_DIR, name);
        if (!fs.existsSync(filePath)) continue;
        const data = fs.readFileSync(filePath);
        manifest.files[name] = {
            bytes: data.length,
            sha256: crypto.createHash('sha256').update(data).digest('hex'),
            sri: 'sha384-' + crypto.createHash('sha384').update(data).digest('base64')
        };
    }
    console.log(JSON.stringify(manifest, null, 2));
}

async function cmdSelfTest() {
    const width = 96;
    const height = 96;
    const pixels = new Uint8ClampedArray(width * height * 4);
    crypto.randomFillSync(pixels);
    for (let i = 3; i < pixels.length; i += 4) pixels[i] = 255;

    const identity = await Core.generateIdentityKeyPair();
    const message = 'Whispr v3 enterprise verification payload';
    const password = 'correct-horse-battery-staple-2026';

    const stats = await Core.encode(pixels, message, password, {
        formatVersion: 3,
        scattered: true,
        compress: true,
        kdfTier: 0,
        signingKey: identity,
        policy: { requirePassword: true, minPasswordLength: 12 }
    });

    const decoded = await Core.decodeDetailed(pixels, password, {
        expectedSignerJwk: identity.publicJwk,
        policy: { requirePassword: true, enforceExpiration: true }
    });

    if (decoded.message !== message || !decoded.metadata.signatureValid || !decoded.metadata.signerTrusted) {
        console.error('Self-test failed.');
        process.exit(1);
    }

    console.log(JSON.stringify({
        status: 'ok',
        formatVersion: stats.version,
        aadAuthenticated: decoded.metadata.aadAuthenticated,
        scattered: stats.scattered,
        compressed: stats.compressed,
        signatureValid: decoded.metadata.signatureValid,
        signerTrusted: decoded.metadata.signerTrusted,
        signerFingerprint: decoded.metadata.signerFingerprint
    }, null, 2));
}

async function main() {
    const [cmd, arg] = process.argv.slice(2);
    if (!cmd || cmd === '--help' || cmd === '-h') {
        printUsage();
        return;
    }
    if (cmd === 'keygen') return cmdKeygen();
    if (cmd === 'inspect-image') return cmdInspectImage(arg);
    if (cmd === 'checksums') return cmdChecksums();
    if (cmd === 'self-test') return cmdSelfTest();
    console.error(`Unknown command: ${cmd}`);
    printUsage();
    process.exit(1);
}

main().catch((err) => {
    console.error(err && err.message ? err.message : String(err));
    process.exit(1);
});
