/**
 * Whispr Studio 2026 UI controller.
 * Uses whispr-worker.js for off-thread cryptography when available,
 * with automatic fallback to WhisprCore for local file:// usage.
 * Makes zero network requests and renders all text safely via textContent.
 */
(function () {
    'use strict';

    const Core = window.WhisprCore;

    const MAX_PNG_BYTES = Core && Core.LIMITS ? Core.LIMITS.maxPngBytes : 128 * 1024 * 1024;
    const MAX_JPEG_BYTES = Core && Core.LIMITS ? Core.LIMITS.maxJpegBytes : 16 * 1024 * 1024;
    const MAX_ATTACHMENT_BYTES = 512 * 1024;
    const MAX_PIXELS = Core && Core.LIMITS ? Core.LIMITS.maxPixels : 40 * 1000 * 1000;
    const MAX_DIMENSION = Core && Core.LIMITS ? Core.LIMITS.maxDimension : 16384;
    const ALLOWED_TYPES = ['image/png', 'image/jpeg'];
    const HEADER_READ_BYTES = 32;

    const STORAGE_KEYS = {
        theme: 'whispr_studio_theme',
        policy: 'whispr_studio_policy',
        contacts: 'whispr_studio_contacts'
    };

    const VIEW_LABELS = {
        encode: 'Encode',
        decode: 'Decode',
        keys: 'Identity Keys',
        policy: 'Security Policy'
    };

    const $ = (id) => document.getElementById(id);

    function createKvRow(keyText, valueText, valueClass) {
        const row = document.createElement('div');
        row.className = 'kv-row';
        const k = document.createElement('span');
        k.className = 'kv-key';
        k.textContent = keyText;
        const v = document.createElement('span');
        v.className = valueClass ? `kv-val ${valueClass}` : 'kv-val';
        v.textContent = valueText;
        row.appendChild(k);
        row.appendChild(v);
        return row;
    }

    function clearChildren(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function formatBytes(n) {
        if (n < 1024) return `${n} B`;
        if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
        return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    }

    function generateRandomPassphrase() {
        const alphabet = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%^&*-_';
        const out = [];
        const limit = Math.floor(256 / alphabet.length) * alphabet.length;
        const buf = new Uint8Array(64);
        while (out.length < 24) {
            window.crypto.getRandomValues(buf);
            for (let i = 0; i < buf.length && out.length < 24; i++) {
                if (buf[i] < limit) {
                    out.push(alphabet[buf[i] % alphabet.length]);
                }
            }
        }
        buf.fill(0);
        return out.join('');
    }

    class WorkerClient {
        constructor() {
            this.worker = null;
            this.nextId = 1;
            this.pending = new Map();
            this.available = false;
            try {
                if (typeof Worker !== 'undefined' && window.location.protocol !== 'file:') {
                    this.worker = new Worker('whispr-worker.js');
                    this.worker.onmessage = (event) => this.handleMessage(event.data);
                    this.worker.onerror = () => this.disableWorker();
                    this.available = true;
                }
            } catch {
                this.available = false;
            }
        }

        disableWorker() {
            this.available = false;
            if (this.worker) {
                this.worker.terminate();
                this.worker = null;
            }
            for (const entry of this.pending.values()) {
                entry.reject(new Error('Worker interrupted. Falling back to main thread.'));
            }
            this.pending.clear();
        }

        handleMessage(data) {
            if (!data || !this.pending.has(data.id)) return;
            const entry = this.pending.get(data.id);
            this.pending.delete(data.id);
            if (data.ok) {
                entry.resolve(data.result);
            } else {
                const err = new Core.WhisprError(
                    data.error && data.error.code ? data.error.code : 'WORKER_ERROR',
                    data.error && data.error.message ? data.error.message : 'Operation failed.'
                );
                entry.reject(err);
            }
        }

        run(action, payload, transfer) {
            return new Promise((resolve, reject) => {
                const id = this.nextId++;
                this.pending.set(id, { resolve, reject });
                this.worker.postMessage({ id, action, payload }, transfer || []);
            });
        }

        async encode(pixels, message, password, options) {
            if (this.available && this.worker) {
                const copy = new Uint8ClampedArray(pixels);
                const result = await this.run(
                    'encode',
                    { pixelsBuffer: copy.buffer, message, password, options },
                    [copy.buffer]
                );
                const updated = new Uint8ClampedArray(result.pixelsBuffer);
                pixels.set(updated);
                updated.fill(0);
                return result.stats;
            }
            return Core.encode(pixels, message, password, options);
        }

        async decode(pixels, password, options) {
            if (this.available && this.worker) {
                const copy = new Uint8ClampedArray(pixels);
                return this.run(
                    'decode',
                    { pixelsBuffer: copy.buffer, password, options },
                    [copy.buffer]
                );
            }
            return Core.decodeDetailed(pixels, password, options);
        }

        async inspect(pixels) {
            if (this.available && this.worker) {
                const copy = new Uint8ClampedArray(pixels);
                return this.run('inspect', { pixelsBuffer: copy.buffer }, [copy.buffer]);
            }
            return Core.inspectPayload(pixels);
        }
    }

    class WhisprStudio {
        constructor() {
            this.workerClient = new WorkerClient();
            this.activeView = 'encode';
            this.encodeImage = null;
            this.decodeImage = null;
            this.encodeAttachment = null;
            this.decodedAttachment = null;
            this.resultBlob = null;
            this.resultUrl = null;
            this.activeIdentity = null;
            this.trustedContacts = [];
            this.formatVersion = 3;
            this.layoutMode = 'scattered';
            this.loadTokens = { encode: 0, decode: 0 };
            this.isBusy = false;
            this.toastTimer = null;
            this.clipboardTimer = null;
            this.clipboardInterval = null;
            this.idleTimer = null;

            this.policy = {
                requirePassword: false,
                minPasswordLength: 12,
                defaultKdfTier: 0,
                enforceExpiration: true,
                autoClearClipboardMs: 30000,
                idleWipeMs: 300000
            };

            this.init();
        }

        init() {
            if (!Core) {
                this.showToast('Failed to load whispr-core.js.', 'err');
                return;
            }
            this.loadTheme();
            this.loadPolicy();
            this.loadContacts();
            this.bindEvents();
            this.syncPolicyUI();
            this.syncIdentityUI();
            this.renderContacts();
            this.switchView('encode');
            $('workerModeVal').textContent = this.workerClient.available
                ? 'Active (off-thread Web Worker)'
                : 'Main-thread fallback (file:// mode)';
            this.resetIdleTimer();
        }

        // ---------- persistence (local UI preferences only) ----------

        safeGet(key) {
            try {
                return localStorage.getItem(key);
            } catch {
                return null;
            }
        }

        safeSet(key, val) {
            try {
                localStorage.setItem(key, val);
            } catch {
                // ignore blocked storage
            }
        }

        loadTheme() {
            const saved = this.safeGet(STORAGE_KEYS.theme);
            const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
            const isDark = saved === null ? prefersDark : saved === 'dark';
            document.documentElement.classList.toggle('dark', isDark);
            $('themeToggle').textContent = isDark ? 'Light Mode' : 'Dark Mode';
        }

        toggleTheme() {
            const isDark = document.documentElement.classList.toggle('dark');
            this.safeSet(STORAGE_KEYS.theme, isDark ? 'dark' : 'light');
            $('themeToggle').textContent = isDark ? 'Light Mode' : 'Dark Mode';
        }

        loadPolicy() {
            const raw = this.safeGet(STORAGE_KEYS.policy);
            if (!raw) return;
            try {
                const parsed = JSON.parse(raw);
                this.applyPolicyObject(parsed, false);
            } catch {
                // ignore invalid stored policy
            }
        }

        savePolicy() {
            this.safeSet(STORAGE_KEYS.policy, JSON.stringify(this.policy));
        }

        applyPolicyObject(obj, save) {
            if (!obj || typeof obj !== 'object') return;
            this.policy.requirePassword = Boolean(obj.requirePassword);
            this.policy.enforceExpiration = obj.enforceExpiration !== false;
            const minLen = Number(obj.minPasswordLength);
            this.policy.minPasswordLength = [0, 8, 12, 16, 20].includes(minLen) ? minLen : 12;
            const kdf = Number(obj.defaultKdfTier);
            this.policy.defaultKdfTier = [0, 1, 2].includes(kdf) ? kdf : 0;
            const clip = Number(obj.autoClearClipboardMs);
            this.policy.autoClearClipboardMs = [0, 30000, 60000].includes(clip) ? clip : 30000;
            const idle = Number(obj.idleWipeMs);
            this.policy.idleWipeMs = [0, 300000, 900000].includes(idle) ? idle : 300000;
            if (save) this.savePolicy();
            this.syncPolicyUI();
            this.resetIdleTimer();
        }

        loadContacts() {
            const raw = this.safeGet(STORAGE_KEYS.contacts);
            if (!raw) return;
            try {
                const list = JSON.parse(raw);
                if (Array.isArray(list)) {
                    this.trustedContacts = list.filter(
                        (c) => c && typeof c.name === 'string' && typeof c.fingerprint === 'string' && c.publicJwk
                    );
                }
            } catch {
                this.trustedContacts = [];
            }
        }

        saveContacts() {
            this.safeSet(STORAGE_KEYS.contacts, JSON.stringify(this.trustedContacts));
        }

        // ---------- event wiring ----------

        bindEvents() {
            // Prevent accidental file navigation on missed drag-and-drop
            window.addEventListener('dragover', (e) => e.preventDefault());
            window.addEventListener('drop', (e) => e.preventDefault());
            window.addEventListener('pagehide', () => this.wipeSession(false));

            const activityEvents = ['pointerdown', 'keydown'];
            for (const ev of activityEvents) {
                window.addEventListener(ev, () => this.resetIdleTimer(), { passive: true });
            }

            // Sidebar navigation
            $('workspaceNav').querySelectorAll('[data-view]').forEach((btn) => {
                btn.addEventListener('click', () => this.switchView(btn.dataset.view));
            });

            $('themeToggle').addEventListener('click', () => this.toggleTheme());
            $('wipeSessionBtn').addEventListener('click', () => this.wipeSession(true));
            $('toastClose').addEventListener('click', () => this.hideToast());

            // Encode controls
            this.bindDropZone('encode');
            this.bindDropZone('decode');

            $('secretMessage').addEventListener('input', () => this.updateCapacity());
            $('encodePassword').addEventListener('input', () => this.updatePasswordStrength());
            $('toggleEncodePw').addEventListener('click', () => this.togglePasswordVisibility('encodePassword', 'toggleEncodePw'));
            $('toggleDecodePw').addEventListener('click', () => this.togglePasswordVisibility('decodePassword', 'toggleDecodePw'));
            $('generatePwBtn').addEventListener('click', () => {
                const pw = generateRandomPassphrase();
                $('encodePassword').value = pw;
                $('encodePassword').type = 'text';
                $('toggleEncodePw').textContent = 'Hide';
                this.updatePasswordStrength();
                this.showToast('Generated a 24-character random passphrase.', 'ok');
            });

            $('attachFileBtn').addEventListener('click', () => $('attachmentInput').click());
            $('attachmentInput').addEventListener('change', (e) => this.handleAttachmentSelected(e.target.files[0]));
            $('clearAttachmentBtn').addEventListener('click', () => this.clearAttachment());

            document.querySelectorAll('[data-format]').forEach((btn) => {
                btn.addEventListener('click', () => {
                    this.formatVersion = Number(btn.dataset.format);
                    document.querySelectorAll('[data-format]').forEach((b) =>
                        b.classList.toggle('active', b === btn)
                    );
                    $('v3OptionsGroup').classList.toggle('hidden', this.formatVersion !== 3);
                    this.updateCapacity();
                });
            });

            document.querySelectorAll('[data-layout]').forEach((btn) => {
                btn.addEventListener('click', () => {
                    this.layoutMode = btn.dataset.layout;
                    document.querySelectorAll('[data-layout]').forEach((b) =>
                        b.classList.toggle('active', b === btn)
                    );
                });
            });

            $('signToggle').addEventListener('change', () => {
                if ($('signToggle').checked && !this.activeIdentity) {
                    $('signToggle').checked = false;
                    this.showToast('Generate or import a signing key in Identity Keys first.', 'err');
                }
                this.updateCapacity();
            });

            $('expirySelect').addEventListener('change', () => this.updateCapacity());
            $('generateBtn').addEventListener('click', () => this.handleEncode());
            $('downloadBtn').addEventListener('click', () => this.downloadSealedImage());
            $('copyImageBtn').addEventListener('click', () => this.copySealedImage());

            // Decode controls
            $('revealBtn').addEventListener('click', () => this.handleDecode());
            $('copyMessageBtn').addEventListener('click', () => this.copyRevealedMessage());
            $('downloadAttachmentBtn').addEventListener('click', () => this.downloadDecodedAttachment());

            // Identity keys controls
            $('generateIdentityBtn').addEventListener('click', () => this.handleGenerateIdentity());
            $('copyPublicKeyBtn').addEventListener('click', () => this.copyPublicKey());
            $('exportPrivateKeyBtn').addEventListener('click', () => this.exportPrivateKey());
            $('clearIdentityBtn').addEventListener('click', () => {
                this.activeIdentity = null;
                $('signToggle').checked = false;
                this.syncIdentityUI();
                this.showToast('Active signing key removed from memory.', 'ok');
            });
            $('importIdentityBtn').addEventListener('click', () => $('importIdentityInput').click());
            $('importIdentityInput').addEventListener('change', (e) => this.handleImportIdentity(e.target.files[0]));
            $('addContactBtn').addEventListener('click', () => this.handleAddContact());

            // Policy controls
            $('policyRequirePassword').addEventListener('change', () => this.readPolicyFromUI());
            $('policyEnforceExpiry').addEventListener('change', () => this.readPolicyFromUI());
            $('policyMinLength').addEventListener('change', () => this.readPolicyFromUI());
            $('policyDefaultKdf').addEventListener('change', () => this.readPolicyFromUI());
            $('policyClipboardTimer').addEventListener('change', () => this.readPolicyFromUI());
            $('policyIdleWipe').addEventListener('change', () => this.readPolicyFromUI());

            $('applyEnterprisePresetBtn').addEventListener('click', () => {
                this.applyPolicyObject({
                    requirePassword: true,
                    minPasswordLength: 16,
                    defaultKdfTier: 1,
                    enforceExpiration: true,
                    autoClearClipboardMs: 30000,
                    idleWipeMs: 300000
                }, true);
                this.showToast('Strict enterprise security preset applied.', 'ok');
            });

            $('exportPolicyBtn').addEventListener('click', () => this.exportPolicy());
            $('importPolicyBtn').addEventListener('click', () => $('importPolicyInput').click());
            $('importPolicyInput').addEventListener('change', (e) => this.importPolicyFile(e.target.files[0]));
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
            zone.addEventListener('dragover', (e) => {
                e.preventDefault();
                zone.classList.add('drag-active');
            });
            zone.addEventListener('dragleave', () => zone.classList.remove('drag-active'));
            zone.addEventListener('drop', (e) => {
                e.preventDefault();
                zone.classList.remove('drag-active');
                const file = e.dataTransfer && e.dataTransfer.files[0];
                if (file) this.processImageFile(file, type);
            });
            input.addEventListener('change', (e) => {
                const file = e.target.files[0];
                if (file) this.processImageFile(file, type);
            });
        }

        switchView(view) {
            if (!VIEW_LABELS[view]) return;
            this.activeView = view;
            $('breadcrumbCurrent').textContent = VIEW_LABELS[view];

            $('workspaceNav').querySelectorAll('[data-view]').forEach((btn) => {
                btn.classList.toggle('active', btn.dataset.view === view);
            });
            document.querySelectorAll('.view-section').forEach((sec) => {
                sec.classList.toggle('hidden', sec.id !== `view-${view}`);
            });

            // Hide revealed plaintext when navigating away from Decode.
            if (view !== 'decode') {
                $('revealedMessage').textContent = '';
                $('decodeOutputArea').classList.add('hidden');
                $('decodeEmptyOutput').classList.remove('hidden');
                this.decodedAttachment = null;
            }
        }

        togglePasswordVisibility(inputId, btnId) {
            const input = $(inputId);
            const show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            $(btnId).textContent = show ? 'Hide' : 'Show';
        }

        // ---------- policy & idle hygiene ----------

        syncPolicyUI() {
            $('policyRequirePassword').checked = this.policy.requirePassword;
            $('policyEnforceExpiry').checked = this.policy.enforceExpiration;
            $('policyMinLength').value = String(this.policy.minPasswordLength);
            $('policyDefaultKdf').value = String(this.policy.defaultKdfTier);
            $('policyClipboardTimer').value = String(this.policy.autoClearClipboardMs);
            $('policyIdleWipe').value = String(this.policy.idleWipeMs);
            $('kdfTierSelect').value = String(this.policy.defaultKdfTier);

            const rules = [];
            if (this.policy.requirePassword) rules.push('Required by policy');
            if (this.policy.minPasswordLength > 0) rules.push(`Min ${this.policy.minPasswordLength} chars`);
            $('passwordPolicyNotice').textContent = rules.join(' · ');
            this.updatePasswordStrength();
        }

        readPolicyFromUI() {
            this.applyPolicyObject({
                requirePassword: $('policyRequirePassword').checked,
                enforceExpiration: $('policyEnforceExpiry').checked,
                minPasswordLength: Number($('policyMinLength').value),
                defaultKdfTier: Number($('policyDefaultKdf').value),
                autoClearClipboardMs: Number($('policyClipboardTimer').value),
                idleWipeMs: Number($('policyIdleWipe').value)
            }, true);
        }

        resetIdleTimer() {
            clearTimeout(this.idleTimer);
            if (!this.policy.idleWipeMs || this.policy.idleWipeMs <= 0) return;
            this.idleTimer = setTimeout(() => {
                const hasSensitiveData = Boolean(
                    this.encodeImage ||
                    this.decodeImage ||
                    this.resultUrl ||
                    $('secretMessage').value ||
                    $('encodePassword').value ||
                    $('decodePassword').value ||
                    $('revealedMessage').textContent
                );
                if (hasSensitiveData) {
                    this.wipeSession(false);
                    this.showToast('Session automatically wiped after inactivity.', 'ok');
                }
            }, this.policy.idleWipeMs);
        }

        wipeSession(notify) {
            if (this.encodeImage) {
                URL.revokeObjectURL(this.encodeImage.url);
                this.encodeImage = null;
            }
            if (this.decodeImage) {
                URL.revokeObjectURL(this.decodeImage.url);
                this.decodeImage = null;
            }
            if (this.resultUrl) {
                URL.revokeObjectURL(this.resultUrl);
                this.resultUrl = null;
            }
            this.resultBlob = null;
            if (this.encodeAttachment && this.encodeAttachment.data) {
                this.encodeAttachment.data.fill(0);
            }
            this.encodeAttachment = null;
            if (this.decodedAttachment && this.decodedAttachment.data) {
                this.decodedAttachment.data.fill(0);
            }
            this.decodedAttachment = null;
            this.activeIdentity = null;
            this.loadTokens.encode += 1;
            this.loadTokens.decode += 1;

            $('secretMessage').value = '';
            $('encodePassword').value = '';
            $('decodePassword').value = '';
            $('encodePassword').type = 'password';
            $('decodePassword').type = 'password';
            $('toggleEncodePw').textContent = 'Show';
            $('toggleDecodePw').textContent = 'Show';
            $('encodeImageInput').value = '';
            $('decodeImageInput').value = '';
            $('attachmentInput').value = '';

            $('encodeThumb').removeAttribute('src');
            $('decodeThumb').removeAttribute('src');
            $('resultImage').removeAttribute('src');
            $('encodeMediaStrip').classList.add('hidden');
            $('decodeMediaStrip').classList.add('hidden');
            $('encodeOutputArea').classList.add('hidden');
            $('encodeEmptyOutput').classList.remove('hidden');
            $('decodeOutputArea').classList.add('hidden');
            $('decodeEmptyOutput').classList.remove('hidden');
            $('preInspectPanel').classList.add('hidden');
            clearChildren($('preInspectList'));
            clearChildren($('encodeStatsList'));
            clearChildren($('decodeVerificationList'));
            $('revealedMessage').textContent = '';
            $('signToggle').checked = false;

            this.clearAttachment();
            this.syncIdentityUI();
            this.updateCapacity();
            this.updatePasswordStrength();

            if (notify) {
                this.showToast('Session wiped: images, passwords, attachments, and in-memory keys cleared.', 'ok');
            }
        }

        // ---------- image upload & pre-decode inspection ----------

        async processImageFile(file, type) {
            if (file.type && !ALLOWED_TYPES.includes(file.type)) {
                this.showToast('Please select a PNG or JPEG image.', 'err');
                $(`${type}ImageInput`).value = '';
                return;
            }
            if (file.size === 0) {
                this.showToast('The selected file is empty.', 'err');
                $(`${type}ImageInput`).value = '';
                return;
            }
            if (file.size > MAX_PNG_BYTES) {
                this.showToast(`Image file is too large. Maximum supported size is ${Math.round(MAX_PNG_BYTES / (1024 * 1024))} MB.`, 'err');
                $(`${type}ImageInput`).value = '';
                return;
            }

            const token = ++this.loadTokens[type];
            this.setBusy(true, 'Validating image header...');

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
            } catch (err) {
                if (token === this.loadTokens[type]) {
                    $(`${type}ImageInput`).value = '';
                    this.showToast(err && err.message ? err.message : 'Invalid image file.', 'err');
                    this.setBusy(false);
                }
                return;
            }

            if (token !== this.loadTokens[type]) return;

            const url = URL.createObjectURL(file);
            const img = new Image();
            img.onload = async () => {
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
                    this.showToast('Image dimensions exceed 40 megapixels or 16384px limit.', 'err');
                    this.setBusy(false);
                    return;
                }

                const prop = type === 'encode' ? 'encodeImage' : 'decodeImage';
                if (this[prop]) URL.revokeObjectURL(this[prop].url);
                this[prop] = { file, img, url, detectedType: headerInfo.type };

                $(`${type}Thumb`).src = url;
                $(`${type}FileName`).textContent = file.name;
                $(`${type}FileSpecs`).textContent = `${img.naturalWidth} x ${img.naturalHeight} px · ${formatBytes(file.size)} · ${headerInfo.type === 'image/png' ? 'PNG' : 'JPEG'}`;
                $(`${type}MediaStrip`).classList.remove('hidden');

                if (type === 'encode') {
                    this.updateCapacity();
                    this.setBusy(false);
                } else {
                    $('decodeOutputArea').classList.add('hidden');
                    $('decodeEmptyOutput').classList.remove('hidden');
                    $('revealedMessage').textContent = '';
                    await this.runPreDecodeInspection(img, headerInfo.type);
                    this.setBusy(false);
                }
            };
            img.onerror = () => {
                URL.revokeObjectURL(url);
                if (token === this.loadTokens[type]) {
                    $(`${type}ImageInput`).value = '';
                    this.showToast('Failed to decode image in browser.', 'err');
                    this.setBusy(false);
                }
            };
            img.src = url;
        }

        async runPreDecodeInspection(img, detectedType) {
            const list = $('preInspectList');
            clearChildren(list);
            let canvas = null;
            let imageData = null;
            try {
                const rendered = this.renderToCanvas(img, false);
                canvas = rendered.canvas;
                imageData = rendered.ctx.getImageData(0, 0, canvas.width, canvas.height);
                const info = await this.workerClient.inspect(imageData.data);

                if (!info.found) {
                    list.appendChild(createKvRow(
                        'Header detection',
                        detectedType === 'image/jpeg'
                            ? 'No Whispr header (JPEG destroys LSB bits)'
                            : 'No Whispr header detected',
                        'text-warn'
                    ));
                } else {
                    list.appendChild(createKvRow('Detected format', `Whispr v${info.version}`, 'tabular text-ok'));
                    list.appendChild(createKvRow(
                        'Passphrase',
                        info.passwordRequired === null
                            ? 'Unknown (legacy v1)'
                            : (info.passwordRequired ? 'Required' : 'Not set (default key)'),
                        info.passwordRequired ? '' : 'text-warn'
                    ));
                    if (info.version === 3) {
                        const features = [];
                        features.push(info.scattered ? 'Key-scattered LSB' : 'Sequential LSB');
                        if (info.compressed) features.push('Deflate');
                        if (info.signed) features.push('Signed');
                        list.appendChild(createKvRow('Envelope features', features.join(' · ')));
                        list.appendChild(createKvRow('KDF work factor', `${info.kdfIterations.toLocaleString()} iterations`, 'tabular'));
                    }
                    list.appendChild(createKvRow('Embedded payload', `${formatBytes(info.payloadBytes)}`, 'tabular'));
                }
                $('preInspectPanel').classList.remove('hidden');
            } catch {
                $('preInspectPanel').classList.add('hidden');
            } finally {
                if (imageData && imageData.data) imageData.data.fill(0);
                if (canvas) {
                    canvas.width = 0;
                    canvas.height = 0;
                }
            }
        }

        // ---------- attachments & capacity ----------

        async handleAttachmentSelected(file) {
            if (!file) return;
            if (file.size === 0 || file.size > MAX_ATTACHMENT_BYTES) {
                this.showToast(`Attachment must be between 1 byte and ${formatBytes(MAX_ATTACHMENT_BYTES)}.`, 'err');
                $('attachmentInput').value = '';
                return;
            }
            const buf = await file.arrayBuffer();
            if (this.encodeAttachment && this.encodeAttachment.data) {
                this.encodeAttachment.data.fill(0);
            }
            this.encodeAttachment = {
                name: file.name,
                type: file.type || 'application/octet-stream',
                data: new Uint8Array(buf)
            };
            $('attachmentStatus').textContent = `${file.name} (${formatBytes(file.size)})`;
            $('clearAttachmentBtn').classList.remove('hidden');
            if (this.formatVersion !== 3) {
                this.formatVersion = 3;
                document.querySelectorAll('[data-format]').forEach((b) =>
                    b.classList.toggle('active', b.dataset.format === '3')
                );
                $('v3OptionsGroup').classList.remove('hidden');
            }
            this.updateCapacity();
        }

        clearAttachment() {
            if (this.encodeAttachment && this.encodeAttachment.data) {
                this.encodeAttachment.data.fill(0);
            }
            this.encodeAttachment = null;
            $('attachmentInput').value = '';
            $('attachmentStatus').textContent = 'None attached (max 512 KB)';
            $('clearAttachmentBtn').classList.add('hidden');
            this.updateCapacity();
        }

        updateCapacity() {
            const msg = $('secretMessage').value;
            const meter = $('capacityMeter');
            meter.classList.remove('meter-ok', 'meter-warn', 'meter-err');

            const required = Core.requiredBytes(msg, {
                formatVersion: this.formatVersion,
                attachment: this.encodeAttachment,
                signingKey: $('signToggle').checked ? this.activeIdentity : null,
                expiresAt: Number($('expirySelect').value) > 0 ? Date.now() + Number($('expirySelect').value) : null
            });

            if (!this.encodeImage) {
                $('encodeImageCapacityLabel').textContent = 'No image loaded';
                $('capacityMeta').textContent = `${formatBytes(required)} estimated`;
                meter.value = 0;
                return;
            }

            const { naturalWidth: w, naturalHeight: h } = this.encodeImage.img;
            const cap = Core.capacityBytes(w, h);
            $('encodeImageCapacityLabel').textContent = `Capacity ${formatBytes(cap)}`;
            $('capacityMeta').textContent = `${formatBytes(required)} / ${formatBytes(cap)}`;

            const pct = cap > 0 ? Math.min(100, Math.round((required / cap) * 100)) : 100;
            meter.value = pct;
            if (required > cap) meter.classList.add('meter-err');
            else if (pct > 80) meter.classList.add('meter-warn');
            else meter.classList.add('meter-ok');
        }

        updatePasswordStrength() {
            const pw = $('encodePassword').value;
            const meter = $('strengthMeter');
            const text = $('passwordStrengthText');
            meter.classList.remove('meter-ok', 'meter-warn', 'meter-err');
            text.classList.remove('text-ok', 'text-warn', 'text-err');

            if (!pw) {
                meter.value = 0;
                if (this.policy.requirePassword) {
                    text.textContent = 'Blocked by security policy: enter a passphrase to encode.';
                    text.classList.add('text-err');
                } else {
                    text.textContent = 'Without a passphrase, anyone using Whispr can read the payload.';
                }
                return;
            }

            let variety = 0;
            if (/[a-z]/.test(pw)) variety += 1;
            if (/[A-Z]/.test(pw)) variety += 1;
            if (/[0-9]/.test(pw)) variety += 1;
            if (/[^a-zA-Z0-9]/.test(pw)) variety += 1;

            const belowPolicy = this.policy.minPasswordLength > 0 && pw.length < this.policy.minPasswordLength;

            if (belowPolicy || pw.length < 10 || (pw.length < 14 && variety < 2)) {
                meter.value = 30;
                meter.classList.add('meter-err');
                text.classList.add('text-err');
                text.textContent = belowPolicy
                    ? `Too short for policy (${pw.length}/${this.policy.minPasswordLength} characters).`
                    : 'Weak passphrase. Use 12+ characters with mixed classes or click Generate.';
            } else if (pw.length < 16 || variety < 3) {
                meter.value = 65;
                meter.classList.add('meter-warn');
                text.classList.add('text-warn');
                text.textContent = 'Moderate passphrase. Adding length improves resistance to offline guessing.';
            } else {
                meter.value = 100;
                meter.classList.add('meter-ok');
                text.classList.add('text-ok');
                text.textContent = 'Strong passphrase.';
            }
        }

        // ---------- canvas & crypto operations ----------

        renderToCanvas(img, flatten) {
            const canvas = document.createElement('canvas');
            canvas.width = img.naturalWidth;
            canvas.height = img.naturalHeight;
            const ctx = canvas.getContext('2d', { willReadFrequently: true });
            if (!ctx) throw new Error('Canvas 2D context is unavailable.');
            if (flatten) {
                ctx.fillStyle = '#ffffff';
                ctx.fillRect(0, 0, canvas.width, canvas.height);
            }
            ctx.drawImage(img, 0, 0);
            return { canvas, ctx };
        }

        async handleEncode() {
            if (this.isBusy) return;
            const message = $('secretMessage').value.trim();
            const password = $('encodePassword').value;

            if (!this.encodeImage) return this.showToast('Select a cover image first.', 'err');
            if (!message && !this.encodeAttachment) return this.showToast('Enter a secret message or attach a file.', 'err');

            const expiryOffset = Number($('expirySelect').value);
            const options = {
                formatVersion: this.formatVersion,
                scattered: this.layoutMode === 'scattered',
                compress: $('compressToggle').checked,
                kdfTier: Number($('kdfTierSelect').value),
                expiresAt: expiryOffset > 0 ? Date.now() + expiryOffset : null,
                signingKey: $('signToggle').checked && this.activeIdentity ? {
                    publicJwk: this.activeIdentity.publicJwk,
                    privateJwk: this.activeIdentity.privateJwk
                } : null,
                attachment: this.encodeAttachment,
                policy: {
                    requirePassword: this.policy.requirePassword,
                    minPasswordLength: this.policy.minPasswordLength
                }
            };

            this.setBusy(true, 'Deriving keys and embedding payload...');
            let canvas = null;
            let imageData = null;
            try {
                const rendered = this.renderToCanvas(this.encodeImage.img, true);
                canvas = rendered.canvas;
                imageData = rendered.ctx.getImageData(0, 0, canvas.width, canvas.height);

                const stats = await this.workerClient.encode(imageData.data, message, password, options);
                rendered.ctx.putImageData(imageData, 0, 0);

                const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
                if (!blob) throw new Error('Browser failed to export lossless PNG.');
                if (blob.size > MAX_PNG_BYTES) {
                    throw new Error(`Generated PNG (${formatBytes(blob.size)}) exceeds the ${Math.round(MAX_PNG_BYTES / (1024 * 1024))} MB safety limit. Use a smaller cover image.`);
                }

                if (this.resultUrl) URL.revokeObjectURL(this.resultUrl);
                this.resultBlob = blob;
                this.resultUrl = URL.createObjectURL(blob);
                $('resultImage').src = this.resultUrl;

                const statsList = $('encodeStatsList');
                clearChildren(statsList);
                statsList.appendChild(createKvRow('Format', `Whispr v${stats.version} ${stats.version === 3 ? '· AAD verified' : ''}`, 'tabular'));
                statsList.appendChild(createKvRow('Output PNG size', formatBytes(blob.size), 'tabular'));
                statsList.appendChild(createKvRow('Embedding', stats.scattered ? 'Key-scattered LSB' : 'Sequential LSB'));
                statsList.appendChild(createKvRow('KDF work factor', `${stats.kdfIterations.toLocaleString()} iterations`, 'tabular'));
                statsList.appendChild(createKvRow('Payload embedded', `${formatBytes(stats.payloadBytes)} / ${formatBytes(stats.capacityBytes)}`, 'tabular'));
                statsList.appendChild(createKvRow('RGB channels flipped', `${(stats.modifiedRatio * 100).toFixed(3)}% (${stats.modifiedBits.toLocaleString()} bits)`, 'tabular'));
                if (stats.compressed) statsList.appendChild(createKvRow('Compression', 'Deflate active', 'text-ok'));
                if (stats.signed && this.activeIdentity) {
                    statsList.appendChild(createKvRow('Signed by', this.activeIdentity.fingerprint, 'tabular text-ok'));
                }

                $('encodeEmptyOutput').classList.add('hidden');
                $('encodeOutputArea').classList.remove('hidden');
                this.showToast('Secret PNG generated. Share as a file to avoid recompression.', 'ok');
            } catch (err) {
                this.showToast(err && err.message ? err.message : 'Failed to encode image.', 'err');
            } finally {
                if (imageData && imageData.data) imageData.data.fill(0);
                if (canvas) {
                    canvas.width = 0;
                    canvas.height = 0;
                }
                this.setBusy(false);
            }
        }

        async handleDecode() {
            if (this.isBusy) return;
            if (!this.decodeImage) return this.showToast('Select a secret image first.', 'err');

            const password = $('decodePassword').value;
            const expectedFp = $('expectedSignerSelect').value;
            const selectedContact = expectedFp
                ? this.trustedContacts.find((c) => c.fingerprint === expectedFp)
                : null;

            const options = {
                policy: {
                    requirePassword: this.policy.requirePassword,
                    enforceExpiration: this.policy.enforceExpiration
                },
                expectedSignerJwk: selectedContact ? selectedContact.publicJwk : null,
                trustedFingerprints: this.trustedContacts.map((c) => c.fingerprint)
            };

            this.setBusy(true, 'Deriving keys and verifying integrity...');
            let canvas = null;
            let imageData = null;
            try {
                const rendered = this.renderToCanvas(this.decodeImage.img, false);
                canvas = rendered.canvas;
                imageData = rendered.ctx.getImageData(0, 0, canvas.width, canvas.height);

                const result = await this.workerClient.decode(imageData.data, password, options);
                const meta = result.metadata;

                const vList = $('decodeVerificationList');
                clearChildren(vList);
                vList.appendChild(createKvRow('Format & integrity', `Whispr v${meta.version} · AES-GCM verified`, 'text-ok'));
                vList.appendChild(createKvRow(
                    'Header AAD',
                    meta.aadAuthenticated ? 'Authenticated (tamper-proof)' : 'Not available in legacy format',
                    meta.aadAuthenticated ? 'text-ok' : 'text-warn'
                ));
                vList.appendChild(createKvRow(
                    'KDF & layout',
                    `${meta.kdfIterations.toLocaleString()} iter · ${meta.scattered ? 'Key-scattered' : 'Sequential'}`,
                    'tabular'
                ));

                if (meta.signed) {
                    const matchedContact = this.trustedContacts.find((c) => c.fingerprint === meta.signerFingerprint);
                    if (!meta.signatureValid) {
                        vList.appendChild(createKvRow('Sender signature', 'Invalid signature', 'text-err'));
                    } else if (selectedContact && !meta.signerTrusted) {
                        vList.appendChild(createKvRow('Sender signature', `Mismatch (expected ${selectedContact.name})`, 'text-err'));
                    } else if (matchedContact) {
                        vList.appendChild(createKvRow('Sender verified', `${matchedContact.name} · ${meta.signerFingerprint}`, 'tabular text-ok'));
                    } else {
                        vList.appendChild(createKvRow('Sender signature', `Valid (untrusted key) · ${meta.signerFingerprint}`, 'tabular text-warn'));
                    }
                } else {
                    vList.appendChild(createKvRow('Sender signature', 'Unsigned payload'));
                }

                if (meta.expiresAt) {
                    const expStr = new Date(meta.expiresAt).toLocaleString();
                    vList.appendChild(createKvRow(
                        'Expiration',
                        meta.expired ? `Expired (${expStr})` : `Valid until ${expStr}`,
                        meta.expired ? 'text-err' : 'text-ok'
                    ));
                }

                $('revealedMessage').textContent = result.message || '(No text message; attachment only)';

                if (this.decodedAttachment && this.decodedAttachment.data) {
                    this.decodedAttachment.data.fill(0);
                }
                this.decodedAttachment = meta.attachment || null;
                if (this.decodedAttachment) {
                    $('downloadAttachmentBtn').textContent = `Download ${this.decodedAttachment.name} (${formatBytes(this.decodedAttachment.data.length)})`;
                    $('downloadAttachmentBtn').classList.remove('hidden');
                } else {
                    $('downloadAttachmentBtn').classList.add('hidden');
                }

                $('decodeEmptyOutput').classList.add('hidden');
                $('decodeOutputArea').classList.remove('hidden');
                this.showToast('Payload decrypted and verified.', 'ok');
            } catch (err) {
                $('decodeOutputArea').classList.add('hidden');
                $('decodeEmptyOutput').classList.remove('hidden');
                $('revealedMessage').textContent = '';
                let text = err && err.message ? err.message : 'Decryption failed.';
                if (err && err.code === 'NO_MESSAGE' && this.decodeImage.detectedType === 'image/jpeg') {
                    text += ' JPEG compression destroys hidden data, so use the original PNG.';
                }
                this.showToast(text, 'err');
            } finally {
                if (imageData && imageData.data) imageData.data.fill(0);
                if (canvas) {
                    canvas.width = 0;
                    canvas.height = 0;
                }
                this.setBusy(false);
            }
        }

        // ---------- downloads & clipboard ----------

        triggerBlobDownload(blob, filename) {
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            a.rel = 'noopener';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        }

        downloadSealedImage() {
            if (!this.resultBlob) return this.showToast('No generated image to download.', 'err');
            this.triggerBlobDownload(this.resultBlob, 'whispr-sealed-image.png');
            this.showToast('PNG downloaded.', 'ok');
        }

        async copySealedImage() {
            if (!this.resultBlob) return this.showToast('No generated image to copy.', 'err');
            if (!(navigator.clipboard && window.ClipboardItem)) {
                return this.showToast('Clipboard image copy is not supported in this browser. Use Download.', 'err');
            }
            try {
                await navigator.clipboard.write([new ClipboardItem({ 'image/png': this.resultBlob })]);
                this.showToast('Sealed PNG copied to clipboard.', 'ok');
            } catch {
                this.showToast('Could not copy image to clipboard. Use Download instead.', 'err');
            }
        }

        async copyRevealedMessage() {
            if (!(navigator.clipboard && navigator.clipboard.writeText)) {
                return this.showToast('Clipboard write is unavailable in this browser.', 'err');
            }
            const text = $('revealedMessage').textContent;
            try {
                await navigator.clipboard.writeText(text);
                this.showToast('Message copied to clipboard.', 'ok');
                this.scheduleClipboardClear();
            } catch {
                this.showToast('Failed to copy message to clipboard.', 'err');
            }
        }

        scheduleClipboardClear() {
            clearTimeout(this.clipboardTimer);
            clearInterval(this.clipboardInterval);
            $('clipboardCountdown').textContent = '';

            const ms = this.policy.autoClearClipboardMs;
            if (!ms || ms <= 0) return;

            let remaining = Math.ceil(ms / 1000);
            $('clipboardCountdown').textContent = `Clipboard clears in ${remaining}s`;
            this.clipboardInterval = setInterval(() => {
                remaining -= 1;
                if (remaining > 0) {
                    $('clipboardCountdown').textContent = `Clipboard clears in ${remaining}s`;
                } else {
                    clearInterval(this.clipboardInterval);
                    $('clipboardCountdown').textContent = '';
                }
            }, 1000);

            this.clipboardTimer = setTimeout(async () => {
                try {
                    await navigator.clipboard.writeText('');
                    $('clipboardCountdown').textContent = 'Clipboard cleared';
                } catch {
                    $('clipboardCountdown').textContent = '';
                }
            }, ms);
        }

        downloadDecodedAttachment() {
            if (!this.decodedAttachment) return;
            const safeName = this.decodedAttachment.name.replace(/[^a-zA-Z0-9._-]/g, '_') || 'attachment.bin';
            const blob = new Blob([this.decodedAttachment.data], { type: 'application/octet-stream' });
            this.triggerBlobDownload(blob, safeName);
            this.showToast(`Downloaded ${safeName}.`, 'ok');
        }

        // ---------- identity keys & trusted contacts ----------

        async handleGenerateIdentity() {
            try {
                this.activeIdentity = await Core.generateIdentityKeyPair();
                this.syncIdentityUI();
                this.showToast('Generated new ECDSA P-256 identity keypair.', 'ok');
            } catch (err) {
                this.showToast(err && err.message ? err.message : 'Key generation failed.', 'err');
            }
        }

        syncIdentityUI() {
            if (!this.activeIdentity) {
                $('noIdentityState').classList.remove('hidden');
                $('activeIdentityPanel').classList.add('hidden');
                $('signKeyHint').textContent = 'Generate an ECDSA P-256 key in Identity Keys';
                $('signToggle').disabled = true;
                $('signToggle').checked = false;
                return;
            }
            $('noIdentityState').classList.add('hidden');
            $('activeIdentityPanel').classList.remove('hidden');
            $('identityFingerprint').textContent = this.activeIdentity.fingerprint;
            $('publicKeyExport').value = JSON.stringify(this.activeIdentity.publicJwk, null, 2);
            $('signKeyHint').textContent = `Active key ${this.activeIdentity.fingerprint}`;
            $('signToggle').disabled = false;
        }

        async copyPublicKey() {
            if (!this.activeIdentity || !(navigator.clipboard && navigator.clipboard.writeText)) return;
            try {
                await navigator.clipboard.writeText($('publicKeyExport').value);
                this.showToast('Public key JWK copied to clipboard.', 'ok');
            } catch {
                this.showToast('Failed to copy public key.', 'err');
            }
        }

        exportPrivateKey() {
            if (!this.activeIdentity) return;
            const blob = new Blob([JSON.stringify(this.activeIdentity, null, 2)], { type: 'application/json' });
            this.triggerBlobDownload(blob, 'whispr-identity-backup.json');
            this.showToast('Private key backup downloaded. Store it securely.', 'ok');
        }

        async handleImportIdentity(file) {
            if (!file) return;
            try {
                const parsed = JSON.parse(await file.text());
                if (!parsed || !parsed.publicJwk || !parsed.privateJwk) {
                    throw new Error('File does not contain a valid Whispr identity backup.');
                }
                const fp = await Core.publicKeyFingerprint(parsed.publicJwk);
                this.activeIdentity = {
                    algorithm: 'ECDSA-P256',
                    createdAt: parsed.createdAt || new Date().toISOString(),
                    fingerprint: fp,
                    publicJwk: parsed.publicJwk,
                    privateJwk: parsed.privateJwk
                };
                this.syncIdentityUI();
                this.showToast(`Imported signing identity (${fp}).`, 'ok');
            } catch (err) {
                this.showToast(err && err.message ? err.message : 'Invalid key backup JSON.', 'err');
            } finally {
                $('importIdentityInput').value = '';
            }
        }

        async handleAddContact() {
            const name = $('contactNameInput').value.trim();
            const rawKey = $('contactKeyInput').value.trim();
            if (!name || !rawKey) {
                return this.showToast('Enter both a contact name and their public key JWK.', 'err');
            }
            try {
                const jwk = JSON.parse(rawKey);
                const fingerprint = await Core.publicKeyFingerprint(jwk);
                const cleanJwk = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
                const existing = this.trustedContacts.findIndex((c) => c.fingerprint === fingerprint);
                if (existing >= 0) {
                    this.trustedContacts[existing] = { name, fingerprint, publicJwk: cleanJwk };
                } else {
                    this.trustedContacts.push({ name, fingerprint, publicJwk: cleanJwk });
                }
                this.saveContacts();
                this.renderContacts();
                $('contactNameInput').value = '';
                $('contactKeyInput').value = '';
                this.showToast(`Added trusted sender ${name}.`, 'ok');
            } catch (err) {
                this.showToast(err && err.message ? err.message : 'Invalid ECDSA P-256 public key JSON.', 'err');
            }
        }

        renderContacts() {
            const tbody = $('contactsTbody');
            const select = $('expectedSignerSelect');
            clearChildren(tbody);
            clearChildren(select);

            const anyOpt = document.createElement('option');
            anyOpt.value = '';
            anyOpt.textContent = 'Verify against any saved trusted contact';
            select.appendChild(anyOpt);

            if (this.trustedContacts.length === 0) {
                $('contactsEmpty').classList.remove('hidden');
                $('contactsTable').classList.add('hidden');
                return;
            }

            $('contactsEmpty').classList.add('hidden');
            $('contactsTable').classList.remove('hidden');

            for (const contact of this.trustedContacts) {
                const opt = document.createElement('option');
                opt.value = contact.fingerprint;
                opt.textContent = `Require ${contact.name} (${contact.fingerprint.slice(0, 14)}...)`;
                select.appendChild(opt);

                const tr = document.createElement('tr');
                const tdName = document.createElement('td');
                tdName.textContent = contact.name;

                const tdFp = document.createElement('td');
                tdFp.className = 'tabular';
                tdFp.textContent = contact.fingerprint;

                const tdAct = document.createElement('td');
                tdAct.className = 'col-actions';
                const rmBtn = document.createElement('button');
                rmBtn.type = 'button';
                rmBtn.className = 'quiet-btn';
                rmBtn.textContent = 'Remove';
                rmBtn.addEventListener('click', () => {
                    this.trustedContacts = this.trustedContacts.filter((c) => c.fingerprint !== contact.fingerprint);
                    this.saveContacts();
                    this.renderContacts();
                    this.showToast(`Removed ${contact.name}.`, 'ok');
                });
                tdAct.appendChild(rmBtn);

                tr.appendChild(tdName);
                tr.appendChild(tdFp);
                tr.appendChild(tdAct);
                tbody.appendChild(tr);
            }
        }

        // ---------- policy JSON export / import ----------

        exportPolicy() {
            const blob = new Blob([JSON.stringify(this.policy, null, 2)], { type: 'application/json' });
            this.triggerBlobDownload(blob, 'whispr-security-policy.json');
            this.showToast('Security policy profile exported.', 'ok');
        }

        async importPolicyFile(file) {
            if (!file) return;
            try {
                const parsed = JSON.parse(await file.text());
                this.applyPolicyObject(parsed, true);
                this.showToast('Security policy profile imported.', 'ok');
            } catch {
                this.showToast('Invalid security policy JSON file.', 'err');
            } finally {
                $('importPolicyInput').value = '';
            }
        }

        // ---------- status UI ----------

        setBusy(busy, label) {
            this.isBusy = busy;
            $('generateBtn').disabled = busy;
            $('revealBtn').disabled = busy;
            if (label) $('busyLabel').textContent = label;
            $('busyIndicator').classList.toggle('hidden', !busy);
        }

        showToast(message, kind) {
            clearTimeout(this.toastTimer);
            const toast = $('toast');
            toast.classList.remove('hidden', 'toast-ok', 'toast-err');
            if (kind === 'ok') toast.classList.add('toast-ok');
            if (kind === 'err') toast.classList.add('toast-err');
            $('toastText').textContent = message;
            this.toastTimer = setTimeout(() => this.hideToast(), kind === 'err' ? 7000 : 4500);
        }

        hideToast() {
            clearTimeout(this.toastTimer);
            $('toast').classList.add('hidden');
        }
    }

    document.addEventListener('DOMContentLoaded', () => new WhisprStudio());
})();
