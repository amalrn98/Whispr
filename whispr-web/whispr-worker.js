/**
 * Whispr Web Worker: runs PBKDF2/HKDF key derivation, AES-GCM encryption,
 * ECDSA P-256 signing/verification, and scattered LSB pixel manipulation
 * off the main UI thread using transferable ArrayBuffers.
 */
'use strict';

importScripts('whispr-core.js');

self.onmessage = async function (event) {
    const { id, action, payload } = event.data || {};
    try {
        if (action === 'encode') {
            const pixels = new Uint8ClampedArray(payload.pixelsBuffer);
            const stats = await self.WhisprCore.encode(
                pixels,
                payload.message,
                payload.password,
                payload.options
            );
            self.postMessage(
                { id, ok: true, result: { pixelsBuffer: pixels.buffer, stats } },
                [pixels.buffer]
            );
            return;
        }

        if (action === 'decode') {
            const pixels = new Uint8ClampedArray(payload.pixelsBuffer);
            const result = await self.WhisprCore.decodeDetailed(
                pixels,
                payload.password,
                payload.options
            );
            // Zero the transferred copy in the worker after decoding.
            pixels.fill(0);
            const transfer = [];
            if (result.metadata && result.metadata.attachment && result.metadata.attachment.data) {
                transfer.push(result.metadata.attachment.data.buffer);
            }
            self.postMessage({ id, ok: true, result }, transfer);
            return;
        }

        if (action === 'inspect') {
            const pixels = new Uint8ClampedArray(payload.pixelsBuffer);
            const info = self.WhisprCore.inspectPayload(pixels);
            pixels.fill(0);
            self.postMessage({ id, ok: true, result: info });
            return;
        }

        self.postMessage({
            id,
            ok: false,
            error: { code: 'INVALID_INPUT', message: 'Unknown worker action.' }
        });
    } catch (err) {
        self.postMessage({
            id,
            ok: false,
            error: {
                code: err && err.code ? err.code : 'WORKER_ERROR',
                message: err && err.message ? err.message : 'Operation failed.'
            }
        });
    }
};
