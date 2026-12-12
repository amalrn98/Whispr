/**
 * Whispr UI. All crypto and steganography lives in whispr-core.js.
 * Nothing in this file makes network requests.
 */
(function () {
    'use strict';

    const Core = window.WhisprCore;

    const MAX_PNG_BYTES = Core && Core.LIMITS ? Core.LIMITS.maxPngBytes : 128 * 1024 * 1024;
    const MAX_JPEG_BYTES = Core && Core.LIMITS ? Core.LIMITS.maxJpegBytes : 16 * 1024 * 1024;
    const MAX_PIXELS = Core && Core.LIMITS ? Core.LIMITS.maxPixels : 40 * 1000 * 1000;
    const MAX_DIMENSION = Core && Core.LIMITS ? Core.LIMITS.maxDimension : 16384;
    const ALLOWED_TYPES = ['image/png', 'image/jpeg'];
    const HEADER_READ_BYTES = 32;

    const $ = (id) => document.getElementById(id);

    class WhisprApp {
        constructor() {
            this.currentEncodeImage = null;
            this.currentDecodeImage = null;
            this.resultBlob = null;
            this.resultUrl = null;
            this.alertTimers = {};
            this.loadTokens = { encode: 0, decode: 0 };
            this.isBusy = false;
            this.init();
        }

        init() {
            if (!Core) {
                this.showError('Failed to load whispr-core.js. Keep it in the same folder as index.html.');
                return;
            }
            this.setupEventListeners();
            this.setupDarkMode();
            this.switchTab('encode');
        }

        // ---------- setup ----------

        setupEventListeners() {
            $('encodeTab').addEventListener('click', () => this.switchTab('encode'));
            $('decodeTab').addEventListener('click', () => this.switchTab('decode'));

            this.bindDropZone('encode');
            this.bindDropZone('decode');

            // Prevent accidental navigation if a file is dropped outside a drop zone.
            window.addEventListener('dragover', (e) => e.preventDefault());
            window.addEventListener('drop', (e) => e.preventDefault());

            $('secretMessage').addEventListener('input', () => this.updateCapacityInfo());
            $('encodePassword').addEventListener('input', () => this.updatePasswordStrength());
            $('generateBtn').addEventListener('click', () => this.generateSecretImage());
            $('revealBtn').addEventListener('click', () => this.revealMessage());
            $('downloadBtn').addEventListener('click', () => this.downloadImage());
            $('copyBtn').addEventListener('click', () => this.copyImageToClipboard());
            $('copyMessageBtn').addEventListener('click', () => this.copyMessageToClipboard());
            $('clearSessionBtn').addEventListener('click', () => this.clearSession(true));
            $('closeError').addEventListener('click', () => this.hideAlert('error'));
            $('closeSuccess').addEventListener('click', () => this.hideAlert('success'));
            $('darkModeToggle').addEventListener('click', () => this.toggleDarkMode());

            window.addEventListener('pagehide', () => this.clearSession(false));
        }

        bindDropZone(type) {
            const zone = $(`${type}DropZone`);
            const input = $(`${type}ImageInput`);
            zone.addEventListener('click', () => input.click());
            zone.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    input.click();
                }
            });
            zone.addEventListener('dragover', (e) => e.preventDefault());
            zone.addEventListener('drop', (e) => {
                e.preventDefault();
                const file = e.dataTransfer && e.dataTransfer.files[0];
                if (file) this.processImageFile(file, type);
            });
            input.addEventListener('change', (e) => {
                const file = e.target.files[0];
                if (file) this.processImageFile(file, type);
            });
        }

        setupDarkMode() {
            let saved = null;
            try {
                saved = localStorage.getItem('darkMode');
            } catch (e) {
                // storage can be blocked (private mode, some file:// setups)
            }
            const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
            const isDark = saved === null ? prefersDark : saved === 'true';
            document.documentElement.classList.toggle('dark', isDark);
        }

        toggleDarkMode() {
            const isDark = document.documentElement.classList.toggle('dark');
            try {
                localStorage.setItem('darkMode', String(isDark));
            } catch (e) {
                // ignore
            }
        }

        switchTab(tab) {
            $('encodeTab').classList.toggle('active', tab === 'encode');
            $('decodeTab').classList.toggle('active', tab === 'decode');
            $('encodeSection').classList.toggle('hidden', tab !== 'encode');
            $('decodeSection').classList.toggle('hidden', tab !== 'decode');
            $('encodeResult').classList.add('hidden');
            $('decodeResult').classList.add('hidden');
            $('revealedMessage').textContent = '';
        }

        clearSession(notify) {
            if (this.currentEncodeImage) {
                URL.revokeObjectURL(this.currentEncodeImage.url);
                this.currentEncodeImage = null;
            }
            if (this.currentDecodeImage) {
                URL.revokeObjectURL(this.currentDecodeImage.url);
                this.currentDecodeImage = null;
            }
            if (this.resultUrl) {
                URL.revokeObjectURL(this.resultUrl);
                this.resultUrl = null;
            }
            this.resultBlob = null;
            this.loadTokens.encode += 1;
            this.loadTokens.decode += 1;

            $('secretMessage').value = '';
            $('encodePassword').value = '';
            $('decodePassword').value = '';
            $('encodeImageInput').value = '';
            $('decodeImageInput').value = '';
            $('encodePreviewImg').removeAttribute('src');
            $('decodePreviewImg').removeAttribute('src');
            $('resultImage').removeAttribute('src');
            $('encodeImagePreview').classList.add('hidden');
            $('decodeImagePreview').classList.add('hidden');
            $('encodeImageInfo').textContent = '';
            $('decodeImageInfo').textContent = '';
            $('encodeResult').classList.add('hidden');
            $('decodeResult').classList.add('hidden');
            $('revealedMessage').textContent = '';

            this.updateCapacityInfo();
            this.updatePasswordStrength();
            if (notify) {
                this.showSuccess('Cleared all loaded images, messages, and passwords.');
            }
        }

        // ---------- files ----------

        async processImageFile(file, type) {
            if (!this.validateImageMetadata(file)) {
                $(`${type}ImageInput`).value = '';
                return;
            }

            const token = ++this.loadTokens[type];
            this.showLoading();

            let headerInfo;
            try {
                const headerBuffer = await file.slice(0, HEADER_READ_BYTES).arrayBuffer();
                headerInfo = Core.inspectImageHeader(new Uint8Array(headerBuffer), {
                    fileSize: file.size,
                    maxPngBytes: MAX_PNG_BYTES,
                    maxJpegBytes: MAX_JPEG_BYTES,
                    maxPixels: MAX_PIXELS,
                    maxDimension: MAX_DIMENSION
                });
            } catch (error) {
                if (token === this.loadTokens[type]) {
                    $(`${type}ImageInput`).value = '';
                    this.showError(error && error.message ? error.message : 'Unsupported or invalid image file.');
                    this.hideLoading();
                }
                return;
            }

            if (token !== this.loadTokens[type]) {
                return;
            }

            const url = URL.createObjectURL(file);
            const img = new Image();
            img.onload = () => {
                if (token !== this.loadTokens[type]) {
                    URL.revokeObjectURL(url);
                    return;
                }

                if (
                    img.naturalWidth <= 0 ||
                    img.naturalHeight <= 0 ||
                    img.naturalWidth > MAX_DIMENSION ||
                    img.naturalHeight > MAX_DIMENSION ||
                    img.naturalWidth * img.naturalHeight > MAX_PIXELS
                ) {
                    URL.revokeObjectURL(url);
                    $(`${type}ImageInput`).value = '';
                    this.showError('Image is too large to process (over 40 megapixels or 16384px per side).');
                    this.hideLoading();
                    return;
                }

                const key = type === 'encode' ? 'currentEncodeImage' : 'currentDecodeImage';
                if (this[key]) URL.revokeObjectURL(this[key].url);

                this[key] = { file, img, url, detectedType: headerInfo.type };
                this.displayImagePreview(img, file, type, url);
                if (type === 'encode') {
                    this.updateCapacityInfo();
                } else {
                    $('decodeResult').classList.add('hidden');
                    $('revealedMessage').textContent = '';
                }
                this.hideLoading();
            };
            img.onerror = () => {
                URL.revokeObjectURL(url);
                if (token === this.loadTokens[type]) {
                    $(`${type}ImageInput`).value = '';
                    this.showError('Failed to load image. Please try a different file.');
                    this.hideLoading();
                }
            };
            img.src = url;
        }

        validateImageMetadata(file) {
            if (file.type && !ALLOWED_TYPES.includes(file.type)) {
                this.showError('Please select a PNG or JPEG image.');
                return false;
            }
            if (file.size === 0) {
                this.showError('The selected file is empty.');
                return false;
            }
            if (file.size > MAX_PNG_BYTES) {
                this.showError(`Image file is too large. Maximum supported size is ${Math.round(MAX_PNG_BYTES / (1024 * 1024))} MB.`);
                return false;
            }
            return true;
        }

        displayImagePreview(img, file, type, url) {
            $(`${type}PreviewImg`).src = url;
            $(`${type}ImagePreview`).classList.remove('hidden');
            const kb = Math.round(file.size / 1024);
            $(`${type}ImageInfo`).textContent = `${img.naturalWidth}\u00d7${img.naturalHeight} pixels, ${kb} KB`;
        }

        updateCapacityInfo() {
            const message = $('secretMessage').value;
            const bytes = new TextEncoder().encode(message).length;
            $('messageLength').textContent = `${message.length} characters (${bytes} bytes)`;

            const info = $('capacityInfo');
            if (!this.currentEncodeImage) {
                info.textContent = '';
                info.classList.remove('capacity-bad', 'capacity-good');
                return;
            }
            const { naturalWidth: w, naturalHeight: h } = this.currentEncodeImage.img;
            const capacity = Core.capacityBytes(w, h);
            const required = Core.requiredBytes(message);
            info.textContent = `Needs ${required} of ${capacity} bytes`;
            info.classList.toggle('capacity-bad', required > capacity);
            info.classList.toggle('capacity-good', required <= capacity);
        }

        updatePasswordStrength() {
            const pw = $('encodePassword').value;
            const el = $('passwordStrength');
            el.classList.remove('strength-weak', 'strength-fair', 'strength-strong');

            if (!pw) {
                el.textContent = 'Without a password, anyone using Whispr can read the message. Set a strong passphrase for real secrecy.';
                return;
            }

            let variety = 0;
            if (/[a-z]/.test(pw)) variety += 1;
            if (/[A-Z]/.test(pw)) variety += 1;
            if (/[0-9]/.test(pw)) variety += 1;
            if (/[^a-zA-Z0-9]/.test(pw)) variety += 1;

            if (pw.length < 10 || (pw.length < 14 && variety < 2)) {
                el.textContent = 'Weak password. Use at least 12 characters with mixed letters, numbers, or a multi-word passphrase.';
                el.classList.add('strength-weak');
            } else if (pw.length < 14 || variety < 3) {
                el.textContent = 'Moderate password. Adding a few more words or symbols makes offline guessing much harder.';
                el.classList.add('strength-fair');
            } else {
                el.textContent = 'Strong passphrase.';
                el.classList.add('strength-strong');
            }
        }

        // ---------- main actions ----------

        /** Draws an image to a canvas. Encoding flattens transparency onto white. */
        renderToCanvas(img, flatten) {
            const canvas = document.createElement('canvas');
            canvas.width = img.naturalWidth;
            canvas.height = img.naturalHeight;
            const ctx = canvas.getContext('2d', { willReadFrequently: true });
            if (!ctx) {
                throw new Error('Canvas 2D context is unavailable in this browser.');
            }
            if (flatten) {
                // Semi-transparent pixels lose RGB precision in canvas, which would
                // corrupt the hidden bits. An opaque background avoids that.
                ctx.fillStyle = '#ffffff';
                ctx.fillRect(0, 0, canvas.width, canvas.height);
            }
            ctx.drawImage(img, 0, 0);
            return { canvas, ctx };
        }

        nextFrame() {
            return new Promise((resolve) => setTimeout(resolve, 0));
        }

        setBusy(busy) {
            this.isBusy = busy;
            $('generateBtn').disabled = busy;
            $('revealBtn').disabled = busy;
            if (busy) this.showLoading();
            else this.hideLoading();
        }

        async generateSecretImage() {
            if (this.isBusy) return;
            const message = $('secretMessage').value.trim();
            const password = $('encodePassword').value;

            if (!message) return this.showError('Please enter a secret message.');
            if (!this.currentEncodeImage) return this.showError('Please select an image first.');

            this.setBusy(true);
            let canvas = null;
            let imageData = null;
            try {
                await this.nextFrame();
                const rendered = this.renderToCanvas(this.currentEncodeImage.img, true);
                canvas = rendered.canvas;
                imageData = rendered.ctx.getImageData(0, 0, canvas.width, canvas.height);

                await Core.encode(imageData.data, message, password);
                rendered.ctx.putImageData(imageData, 0, 0);

                const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
                if (!blob) throw new Error('The browser could not create the PNG.');
                if (blob.size > MAX_PNG_BYTES) {
                    throw new Error(`Generated PNG exceeds the ${Math.round(MAX_PNG_BYTES / (1024 * 1024))} MB limit. Use a smaller cover image.`);
                }

                if (this.resultUrl) URL.revokeObjectURL(this.resultUrl);
                this.resultBlob = blob;
                this.resultUrl = URL.createObjectURL(blob);
                $('resultImage').src = this.resultUrl;
                $('encodeResult').classList.remove('hidden');
                this.showSuccess('Secret image generated. Share it as a file, not as a compressed photo.');
            } catch (error) {
                this.showError(error && error.message ? error.message : 'Failed to generate secret image.');
            } finally {
                if (imageData && imageData.data) imageData.data.fill(0);
                if (canvas) {
                    canvas.width = 0;
                    canvas.height = 0;
                }
                this.setBusy(false);
            }
        }

        async revealMessage() {
            if (this.isBusy) return;
            const password = $('decodePassword').value;
            if (!this.currentDecodeImage) return this.showError('Please select an image first.');

            this.setBusy(true);
            let canvas = null;
            let imageData = null;
            try {
                await this.nextFrame();
                const rendered = this.renderToCanvas(this.currentDecodeImage.img, false);
                canvas = rendered.canvas;
                imageData = rendered.ctx.getImageData(0, 0, canvas.width, canvas.height);
                const message = await Core.decode(imageData.data, password);

                $('revealedMessage').textContent = message;
                $('decodeResult').classList.remove('hidden');
                this.showSuccess('Message revealed.');
            } catch (error) {
                $('decodeResult').classList.add('hidden');
                $('revealedMessage').textContent = '';
                let text = error && error.message ? error.message : 'Failed to decode message.';
                if (error && error.code === 'NO_MESSAGE' && this.currentDecodeImage.detectedType === 'image/jpeg') {
                    text += ' JPEG compression destroys hidden data, so use the original PNG.';
                }
                this.showError(text);
            } finally {
                if (imageData && imageData.data) imageData.data.fill(0);
                if (canvas) {
                    canvas.width = 0;
                    canvas.height = 0;
                }
                this.setBusy(false);
            }
        }

        downloadImage() {
            if (!this.resultUrl) return this.showError('No image to download.');
            const a = document.createElement('a');
            a.href = this.resultUrl;
            a.download = 'whispr-secret-image.png';
            a.rel = 'noopener';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            this.showSuccess('Image downloaded.');
        }

        async copyImageToClipboard() {
            if (!this.resultBlob) return this.showError('No image to copy.');
            if (!(navigator.clipboard && window.ClipboardItem)) {
                return this.showError('Copying images is not supported in this browser. Use Download instead.');
            }
            try {
                await navigator.clipboard.write([new ClipboardItem({ 'image/png': this.resultBlob })]);
                this.showSuccess('Image copied to clipboard.');
            } catch (error) {
                this.showError('Failed to copy image to clipboard. Use Download instead.');
            }
        }

        async copyMessageToClipboard() {
            if (!(navigator.clipboard && navigator.clipboard.writeText)) {
                return this.showError('Clipboard access is not available in this browser.');
            }
            try {
                await navigator.clipboard.writeText($('revealedMessage').textContent);
                this.showSuccess('Message copied to clipboard.');
            } catch (error) {
                this.showError('Failed to copy message to clipboard.');
            }
        }

        // ---------- ui helpers ----------

        showLoading() {
            $('loadingIndicator').classList.remove('hidden');
        }

        hideLoading() {
            $('loadingIndicator').classList.add('hidden');
        }

        showAlert(type, message, ms) {
            clearTimeout(this.alertTimers[type]);
            $(`${type}Message`).textContent = message;
            $(`${type}Alert`).classList.remove('hidden');
            this.alertTimers[type] = setTimeout(() => this.hideAlert(type), ms);
        }

        showError(message) {
            this.showAlert('error', message, 7000);
        }

        showSuccess(message) {
            this.showAlert('success', message, 4000);
        }

        hideAlert(type) {
            clearTimeout(this.alertTimers[type]);
            $(`${type}Alert`).classList.add('hidden');
        }
    }

    document.addEventListener('DOMContentLoaded', () => new WhisprApp());
})();
