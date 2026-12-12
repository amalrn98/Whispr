'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { resolveSafePath, SECURITY_HEADERS } = require('../server.js');

const WEB_DIR = path.resolve(__dirname, '..', 'whispr-web');

test('all HTML pages enforce strict CSP without unsafe-inline or external resources', () => {
    for (const page of ['index.html', 'classic.html']) {
        const html = fs.readFileSync(path.join(WEB_DIR, page), 'utf8');
        const cspMatch = html.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i);
        assert.ok(cspMatch, `${page} must define a Content-Security-Policy meta tag`);
        const csp = cspMatch[1];

        assert.match(csp, /default-src 'none'/);
        assert.match(csp, /script-src 'self'/);
        assert.match(csp, /style-src 'self'/);
        assert.match(csp, /worker-src 'self'/);
        assert.match(csp, /connect-src 'none'/);
        assert.doesNotMatch(csp, /unsafe-inline/i);
        assert.doesNotMatch(csp, /unsafe-eval/i);

        assert.doesNotMatch(html, /<style\b/i, `${page} must not contain inline <style> blocks`);
        assert.doesNotMatch(html, /\sstyle=/i, `${page} must not contain inline style attributes`);
        assert.doesNotMatch(html, /\son[a-z]+\s*=/i, `${page} must not contain inline event handlers`);
        const htmlWithoutSvgXmlns = html.replace(/xmlns=['"]http:\/\/www\.w3\.org\/2000\/svg['"]/gi, '');
        assert.doesNotMatch(htmlWithoutSvgXmlns, /(https?:)?\/\//i, `${page} must not reference external URLs`);
    }
});

test('vercel.json enforces strict CSP and security isolation headers', () => {
    const config = JSON.parse(fs.readFileSync(path.join(WEB_DIR, 'vercel.json'), 'utf8'));
    const headers = Object.fromEntries(config.headers[0].headers.map((h) => [h.key, h.value]));

    assert.match(headers['Content-Security-Policy'], /default-src 'none'/);
    assert.match(headers['Content-Security-Policy'], /script-src 'self'/);
    assert.match(headers['Content-Security-Policy'], /style-src 'self'/);
    assert.match(headers['Content-Security-Policy'], /worker-src 'self'/);
    assert.match(headers['Content-Security-Policy'], /connect-src 'none'/);
    assert.match(headers['Content-Security-Policy'], /frame-ancestors 'none'/);
    assert.doesNotMatch(headers['Content-Security-Policy'], /unsafe-inline/i);

    assert.equal(headers['X-Content-Type-Options'], 'nosniff');
    assert.equal(headers['X-Frame-Options'], 'DENY');
    assert.equal(headers['Referrer-Policy'], 'no-referrer');
    assert.equal(headers['Cross-Origin-Opener-Policy'], 'same-origin');
    assert.equal(headers['Cross-Origin-Embedder-Policy'], 'require-corp');
    assert.equal(headers['Cross-Origin-Resource-Policy'], 'same-origin');
});

test('all client JS and CSS files contain no network APIs, unsafe DOM sinks, or external URLs', () => {
    for (const cssFile of ['studio.css', 'styles.css']) {
        const css = fs.readFileSync(path.join(WEB_DIR, cssFile), 'utf8');
        assert.doesNotMatch(css, /(https?:)?\/\//i, `${cssFile} must not reference external URLs`);
    }

    for (const jsFile of ['whispr-core.js', 'whispr-worker.js', 'studio.js', 'script.js']) {
        const js = fs.readFileSync(path.join(WEB_DIR, jsFile), 'utf8');
        assert.doesNotMatch(js, /\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b/, `${jsFile} must not use network APIs`);
        assert.doesNotMatch(js, /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|Function)\b/, `${jsFile} must not use unsafe DOM sinks`);
    }
});

test('static server blocks path traversal, dotfiles, and non-web files', () => {
    assert.ok(resolveSafePath('/')?.filePath.endsWith(path.join('whispr-web', 'index.html')));
    assert.ok(resolveSafePath('/classic.html')?.filePath.endsWith(path.join('whispr-web', 'classic.html')));
    assert.ok(resolveSafePath('/studio.js')?.filePath.endsWith(path.join('whispr-web', 'studio.js')));
    assert.ok(resolveSafePath('/studio.css')?.filePath.endsWith(path.join('whispr-web', 'studio.css')));
    assert.ok(resolveSafePath('/whispr-worker.js')?.filePath.endsWith(path.join('whispr-web', 'whispr-worker.js')));

    assert.equal(resolveSafePath('/../package.json'), null);
    assert.equal(resolveSafePath('/..%2fpackage.json'), null);
    assert.equal(resolveSafePath('/%2e%2e/server.js'), null);
    assert.equal(resolveSafePath('/vercel.json'), null);
    assert.equal(resolveSafePath('/.env'), null);
    assert.equal(resolveSafePath('/index.html%00.png'), null);
    assert.equal(resolveSafePath('/..\\package.json'), null);

    assert.doesNotMatch(SECURITY_HEADERS['Content-Security-Policy'], /unsafe-inline/i);
    assert.match(SECURITY_HEADERS['Content-Security-Policy'], /worker-src 'self'/);
    assert.match(SECURITY_HEADERS['Content-Security-Policy'], /connect-src 'none'/);
});
