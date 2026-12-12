'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const WEB_DIR = path.resolve(__dirname, 'whispr-web');
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

const MIME_TYPES = Object.freeze({
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.ico': 'image/x-icon'
});

const SECURITY_HEADERS = Object.freeze({
    'Content-Security-Policy':
        "default-src 'none'; script-src 'self'; style-src 'self'; worker-src 'self'; img-src 'self' blob: data:; connect-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'",
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy':
        'camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=(), accelerometer=(), gyroscope=(), magnetometer=()',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'X-Permitted-Cross-Domain-Policies': 'none'
});

/**
 * Resolves a request URL path safely inside WEB_DIR.
 * Returns null for traversal attempts, dotfiles, non-allowlisted extensions,
 * or malformed URI encodings.
 */
function resolveSafePath(rawUrl) {
    const rawPath = String(rawUrl || '/').split(/[?#]/, 1)[0];
    let pathname;
    try {
        pathname = decodeURIComponent(rawPath);
    } catch {
        return null;
    }

    if (!pathname.startsWith('/') || pathname.includes('\0') || pathname.includes('\\')) {
        return null;
    }

    const relative = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    const segments = relative.split('/');
    if (segments.some((seg) => seg === '' || seg === '.' || seg === '..' || seg.startsWith('.'))) {
        return null;
    }

    const resolved = path.resolve(WEB_DIR, relative);
    if (!resolved.startsWith(WEB_DIR + path.sep)) {
        return null;
    }

    const ext = path.extname(resolved).toLowerCase();
    if (!Object.prototype.hasOwnProperty.call(MIME_TYPES, ext)) {
        return null;
    }

    return { filePath: resolved, contentType: MIME_TYPES[ext] };
}

function createServer() {
    return http.createServer((req, res) => {
        const method = req.method || 'GET';
        if (method !== 'GET' && method !== 'HEAD') {
            res.writeHead(405, {
                ...SECURITY_HEADERS,
                Allow: 'GET, HEAD',
                'Content-Type': 'text/plain; charset=utf-8'
            });
            res.end('Method Not Allowed');
            return;
        }

        const target = resolveSafePath(req.url);
        if (!target) {
            res.writeHead(404, {
                ...SECURITY_HEADERS,
                'Content-Type': 'text/plain; charset=utf-8'
            });
            res.end('Not Found');
            return;
        }

        fs.readFile(target.filePath, (err, data) => {
            if (err) {
                res.writeHead(404, {
                    ...SECURITY_HEADERS,
                    'Content-Type': 'text/plain; charset=utf-8'
                });
                res.end('Not Found');
                return;
            }

            res.writeHead(200, {
                ...SECURITY_HEADERS,
                'Content-Type': target.contentType,
                'Content-Length': data.length,
                'Cache-Control': 'no-cache'
            });

            if (method === 'HEAD') {
                res.end();
                return;
            }
            res.end(data);
        });
    });
}

if (require.main === module) {
    const server = createServer();
    server.listen(PORT, HOST, () => {
        console.log(`Whispr listening on http://${HOST}:${PORT}`);
    });
}

module.exports = { createServer, resolveSafePath, SECURITY_HEADERS, WEB_DIR };
