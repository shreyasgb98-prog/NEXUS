// NEXUS AI: Workstation Settings & Key Vault Manager
// Manages multi-provider AI selection, write-only PIN-protected API key vault,
// SQLite pragma inspection, telemetry pruning, and detector parameters.

const AI_PROVIDER_MODELS = {
    ollama: ['llama3.2', 'llama3.1', 'qwen2.5:7b', 'mistral'],
    gemini: ['gemini-3.8-flash', 'gemini-3.5-flash-lite', 'gemini-4-hydrogen'],
    claude: ['claude-sonnet-4-20250514', 'claude-3-5-haiku-latest'],
    openai: ['gpt-4o-mini', 'gpt-4o']
};

class SettingsManager {
    constructor() {
        this.initialized = false;
        this.vaultConfig = null;
        this.pendingCalibration = null;
        this._mlStatusLoaded = false;
        this._mlStatusTimer = null;
    }

    init() {
        if (this.initialized) return;
        this.initialized = true;

        const btnSaveSettings = document.getElementById('btnSaveSettings');
        if (btnSaveSettings) {
            btnSaveSettings.onclick = () => this.saveSettings();
        }

        const btnTestOnline = document.getElementById('btnTestOnlineProvider');
        if (btnTestOnline) {
            btnTestOnline.onclick = () => this.testOnlineProvider();
        }

        const btnTestOllama = document.getElementById('btnTestOfflineOllama');
        if (btnTestOllama) {
            btnTestOllama.onclick = () => this.testOfflineOllama();
        }

        const btnClearKey = document.getElementById('btnClearApiKey');
        if (btnClearKey) {
            btnClearKey.onclick = () => this.clearApiKey();
        }

        const btnFetchModels = document.getElementById('btnFetchModels');
        if (btnFetchModels) {
            btnFetchModels.onclick = () => this.fetchProviderModels();
        }

        const btnRetrainMl = document.getElementById('btnRetrainMl');
        if (btnRetrainMl) {
            btnRetrainMl.onclick = () => this.retrainMlBaseline();
        }

        const btnAiCalibrate = document.getElementById('btnAiCalibrateAudit');
        if (btnAiCalibrate) {
            btnAiCalibrate.onclick = () => this.runAiCalibrationAudit();
        }

        const btnApplyCal = document.getElementById('btnApplyCalibration');
        if (btnApplyCal) {
            btnApplyCal.onclick = () => this.applyProposedCalibration();
        }

        const selModel = document.getElementById('selectCloudModel');
        if (selModel) {
            selModel.onchange = () => this.toggleCustomModelRow(selModel.value === '__custom__', true);
        }

        const selProvider = document.getElementById('selectAiProvider');
        if (selProvider) {
            selProvider.onchange = () => {
                this.populateProviderModels(selProvider.value);
                this.updateVaultBadges(this.vaultConfig);
            };
        }

        const selPermission = document.getElementById('selectAssistantPermission');
        if (selPermission) {
            try {
                const savedPerm = localStorage.getItem('nexus_assistant_permission') || 'ask';
                selPermission.value = savedPerm;
            } catch (e) {
                selPermission.value = 'ask';
            }
            selPermission.onchange = () => {
                try {
                    localStorage.setItem('nexus_assistant_permission', selPermission.value || 'ask');
                } catch (e) {
                    // Ignore storage errors
                }
                const app = window.nexusApp;
                if (app && app.assistant && typeof app.assistant.updateContextBar === 'function') {
                    app.assistant.updateContextBar();
                }
            };
        }

        this.populateProviderModels('ollama');
        const settingsPanel = document.getElementById('panel-settings');
        const isSettingsActive = Boolean(
            settingsPanel && (settingsPanel.classList.contains('active') || settingsPanel.style.display === 'flex')
        );
        if (isSettingsActive) {
            this.loadSettings();
        }
    }

    toggleCustomModelRow(show, focusInput = false) {
        const row = document.getElementById('customCloudModelRow');
        const input = document.getElementById('inputCustomCloudModel');
        if (row) row.style.display = show ? 'flex' : 'none';
        if (show && focusInput && input) input.focus();
    }

    getSelectedModel() {
        const selCloudModel = document.getElementById('selectCloudModel');
        const inCustomModel = document.getElementById('inputCustomCloudModel');
        const inLlmModel = document.getElementById('inputLlmModel');
        if (selCloudModel && selCloudModel.value === '__custom__') {
            return (inCustomModel ? inCustomModel.value.trim() : '') || (inLlmModel ? inLlmModel.value.trim() : 'llama3.2');
        }
        return (selCloudModel ? selCloudModel.value : '') || (inLlmModel ? inLlmModel.value.trim() : 'llama3.2');
    }

    populateProviderModels(provider, selectedModel = null, customModelsList = null) {
        const selModel = document.getElementById('selectCloudModel');
        if (!selModel) return;

        const normalized = String(provider || 'ollama').toLowerCase();
        const models = (Array.isArray(customModelsList) && customModelsList.length > 0)
            ? customModelsList
            : (AI_PROVIDER_MODELS[normalized] || AI_PROVIDER_MODELS.ollama);

        selModel.innerHTML = '';

        models.forEach(modelId => {
            const opt = document.createElement('option');
            opt.value = modelId;
            opt.textContent = modelId;
            selModel.appendChild(opt);
        });

        const customOpt = document.createElement('option');
        customOpt.value = '__custom__';
        customOpt.textContent = 'Custom Model ID...';
        selModel.appendChild(customOpt);

        const customInput = document.getElementById('inputCustomCloudModel');
        if (normalized === 'gemini' && (selectedModel === 'gemini-2.5-flash' || selectedModel === 'gemini-2.5-pro')) {
            selectedModel = 'gemini-3.8-flash';
        }
        if (selectedModel) {
            if (models.includes(selectedModel)) {
                selModel.value = selectedModel;
                if (customInput) customInput.value = '';
                this.toggleCustomModelRow(false);
            } else {
                selModel.value = '__custom__';
                if (customInput) customInput.value = selectedModel;
                this.toggleCustomModelRow(true);
            }
        } else {
            if (customInput) customInput.value = '';
            this.toggleCustomModelRow(false);
        }
    }

    async fetchProviderModels() {
        const btn = document.getElementById('btnFetchModels');
        const selProvider = document.getElementById('selectAiProvider');
        const inLlmUrl = document.getElementById('inputLlmUrl');

        const provider = selProvider ? selProvider.value : 'ollama';
        const ollamaUrl = inLlmUrl ? inLlmUrl.value.trim() : 'http://localhost:11434';
        const currentSelected = this.getSelectedModel();

        const originalText = btn ? btn.textContent : 'Fetch Models';
        if (btn) {
            btn.textContent = 'Fetching...';
            btn.disabled = true;
        }

        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 8000);
        try {
            const url = `/api/assistant/models?provider=${encodeURIComponent(provider)}&ollama_url=${encodeURIComponent(ollamaUrl)}`;
            const resp = await fetch(url, { signal: controller.signal });
            const data = await resp.json();
            const models = Array.isArray(data.models) ? data.models : [];

            this.populateProviderModels(provider, currentSelected, models);

            if (data.source === 'live') {
                this.showVaultStatus(`Loaded ${models.length} live models for ${provider.toUpperCase()}.`, '#22c55e');
            } else if (data.source === 'fallback') {
                const errSuffix = data.error ? ` (${data.error})` : '';
                this.showVaultStatus(`Using ${models.length} fallback preset(s) for ${provider.toUpperCase()}${errSuffix}.`, '#f59e0b');
            } else {
                this.showVaultStatus(`Loaded ${models.length} model(s) for ${provider.toUpperCase()}.`, 'var(--text-primary)');
            }
        } catch (err) {
            const msg = (err && err.name === 'AbortError') ? 'Request timed out after 8s' : err.message;
            this.showVaultStatus(`Failed to fetch models: ${msg}`, '#ef4444');
        } finally {
            clearTimeout(timeoutId);
            if (btn) {
                btn.textContent = originalText;
                btn.disabled = false;
            }
        }
    }

    updateVaultBadges(cfg) {
        const keyBadge = document.getElementById('apiKeyStatusBadge');
        const selProvider = document.getElementById('selectAiProvider');
        const provider = selProvider ? selProvider.value : 'ollama';

        if (keyBadge) {
            if (provider === 'ollama') {
                keyBadge.textContent = 'LOCAL (NO KEY)';
                keyBadge.classList.remove('configured');
            } else {
                const keyEntry = cfg && cfg.keys && cfg.keys[provider];
                if (keyEntry && keyEntry.configured) {
                    keyBadge.textContent = keyEntry.masked_hint ? `CONFIGURED: ${keyEntry.masked_hint}` : 'CONFIGURED';
                    keyBadge.classList.add('configured');
                } else {
                    const maskedMap = (cfg && (cfg.masked_keys || cfg.key_masks || cfg.configured_keys)) || {};
                    const rawMask = maskedMap[provider];
                    if (typeof rawMask === 'string' && rawMask.trim()) {
                        keyBadge.textContent = `CONFIGURED: ${rawMask}`;
                        keyBadge.classList.add('configured');
                    } else if (rawMask === true) {
                        keyBadge.textContent = 'CONFIGURED';
                        keyBadge.classList.add('configured');
                    } else {
                        keyBadge.textContent = 'NOT CONFIGURED';
                        keyBadge.classList.remove('configured');
                    }
                }
            }
        }
    }

    applyVaultConfig(cfg) {
        if (!cfg || typeof cfg !== 'object') return;
        this.vaultConfig = cfg;

        const selProvider = document.getElementById('selectAiProvider');
        const inLlmUrl = document.getElementById('inputLlmUrl');
        const inLlmModel = document.getElementById('inputLlmModel');

        const activeProvider = String(cfg.active_provider || 'ollama').toLowerCase();
        if (selProvider) selProvider.value = activeProvider;
        if (inLlmUrl && cfg.ollama_url) inLlmUrl.value = cfg.ollama_url;
        if (inLlmModel && cfg.ollama_model) inLlmModel.value = cfg.ollama_model;

        const activeModel = cfg.active_model || (activeProvider === 'ollama' ? (cfg.ollama_model || 'llama3.2') : null);
        this.populateProviderModels(activeProvider, activeModel);
        this.updateVaultBadges(cfg);

        const app = window.nexusApp;
        if (app && app.assistant && typeof app.assistant.updateEngineIndicator === 'function') {
            app.assistant.updateEngineIndicator(cfg);
        }
    }

    async refreshDatabaseStatus() {
        if (window.nexusApp && window.nexusApp.mode === 'REPLAY') return;
        // Dynamic Database Pragmas inspection
        const inDbSize = document.getElementById('inputSqliteDbSize');
        if (inDbSize) inDbSize.value = 'Loading...';
        if (this._dbStatusController) {
            this._dbStatusController.abort();
        }
        const controller = new AbortController();
        this._dbStatusController = controller;
        const timeoutId = setTimeout(() => controller.abort(), 8000);
        try {
            const res = await fetch(`/api/database/status?mode=${encodeURIComponent(this.getActiveModeParam())}`, { signal: controller.signal });
            if (!res.ok) {
                if (inDbSize) inDbSize.value = '-- bytes';
                return;
            }
            const data = await res.json();
            const inJournal = document.getElementById('inputSqliteJournal');
            const inSync = document.getElementById('inputSqliteSync');

            if (inJournal && data.journal_mode) {
                inJournal.value = `WAL Mode (PRAGMA journal_mode=${String(data.journal_mode).toUpperCase()})`;
            }
            if (inSync) {
                const syncLabel = String(data.synchronous_str || data.synchronous || 'normal').toUpperCase();
                inSync.value = `${syncLabel} (PRAGMA synchronous=${syncLabel})`;
            }
            const sizeBytes = Number(data.size_bytes ?? data.database_size_bytes);
            const freeBytes = Number(data.free_bytes ?? 0);
            const usedBytes = Number(data.used_bytes ?? sizeBytes);
            if (inDbSize && Number.isFinite(sizeBytes)) {
                const fmtBytes = (b) => b >= 1024 * 1024
                    ? `${(b / (1024 * 1024)).toFixed(2)} MB`
                    : `${(b / 1024).toFixed(1)} KB`;
                if (Number.isFinite(freeBytes) && freeBytes >= 65536 && Number.isFinite(usedBytes)) {
                    inDbSize.value = `${sizeBytes.toLocaleString()} bytes (${fmtBytes(sizeBytes)} | ${fmtBytes(usedBytes)} active)`;
                } else {
                    inDbSize.value = `${sizeBytes.toLocaleString()} bytes (${fmtBytes(sizeBytes)})`;
                }
            } else if (inDbSize) {
                inDbSize.value = '-- bytes';
            }
        } catch (e) {
            if (e && e.name === 'AbortError') return;
            if (inDbSize) inDbSize.value = '-- bytes';
        } finally {
            clearTimeout(timeoutId);
            if (this._dbStatusController === controller) {
                this._dbStatusController = null;
            }
        }
    }

    async loadSettings() {
        try {
            localStorage.removeItem('nexus_api_key');
        } catch (e) {
            // Ignore storage errors
        }

        await this.refreshDatabaseStatus();

        // Load non-secret local preferences
        try {
            const raw = localStorage.getItem('nexus_settings');
            const maxWin = localStorage.getItem('nexus_max_windows');
            const pruneDays = localStorage.getItem('nexus_prune_days');

            const inMaxWindows = document.getElementById('inputMaxWindows');
            const inPruneDays = document.getElementById('inputPruneDays');
            const inLlmUrl = document.getElementById('inputLlmUrl');
            const inLlmModel = document.getElementById('inputLlmModel');
            const inAlpha = document.getElementById('inputAlpha');
            const inZ = document.getElementById('inputZScore');
            const inFixed = document.getElementById('inputFixedThreshold');
            const inWarmup = document.getElementById('inputWarmup');

            if (maxWin !== null && inMaxWindows) inMaxWindows.value = maxWin;
            if (pruneDays !== null && inPruneDays) inPruneDays.value = pruneDays;

            if (raw) {
                const s = JSON.parse(raw);
                if (s.maxWindows !== undefined && inMaxWindows && maxWin === null) inMaxWindows.value = s.maxWindows;
                if (s.pruneDays !== undefined && inPruneDays && pruneDays === null) inPruneDays.value = s.pruneDays;
                if (s.llmUrl && inLlmUrl) inLlmUrl.value = s.llmUrl;
                if (s.llmModel && inLlmModel) inLlmModel.value = s.llmModel;
                if (s.alpha && inAlpha) inAlpha.value = s.alpha;
                if (s.zScore && inZ) inZ.value = s.zScore;
                if (s.fixedThreshold && inFixed) inFixed.value = s.fixedThreshold;
                if (s.warmup && inWarmup) inWarmup.value = s.warmup;
            }
        } catch (e) {
            // Standalone fallback
        }

        // Fetch backend AI vault config (never returns raw API keys)
        try {
            const cfgRes = await fetch('/api/assistant/config');
            if (cfgRes.ok) {
                const cfg = await cfgRes.json();
                this.applyVaultConfig(cfg);
            }
        } catch (e) {
            // Standalone fallback
        }

        const settingsPanel = document.getElementById('panel-settings');
        const isSettingsActive = Boolean(
            settingsPanel && (settingsPanel.classList.contains('active') || settingsPanel.style.display === 'flex')
        );
        if (isSettingsActive) {
            await this.loadMlStatus();
        } else if (!this._mlStatusTimer && !this._mlStatusLoaded) {
            this._mlStatusTimer = setTimeout(() => {
                this._mlStatusTimer = null;
                if (!this._mlStatusLoaded) {
                    this.loadMlStatus();
                }
            }, 1200);
        }
    }

    getActiveModeParam() {
        const app = window.nexusApp;
        if (app && app.mode) {
            return app.mode === 'LIVE' ? 'live' : 'simulation';
        }
        return localStorage.getItem('nexus_active_mode') === 'LIVE' ? 'live' : 'simulation';
    }

    async loadMlStatus() {
        if (this._mlStatusTimer) {
            clearTimeout(this._mlStatusTimer);
            this._mlStatusTimer = null;
        }
        const statusBarMl = document.getElementById('statusMlIndicator');
        if (window.nexusApp && window.nexusApp.mode === 'REPLAY') {
            if (statusBarMl) statusBarMl.textContent = 'ML: REPLAY (N/A)';
            return;
        }
        const mode = this.getActiveModeParam();
        const badge = document.getElementById('mlModelStateBadge');
        const paramsEl = document.getElementById('mlActiveParamsText');
        const fpEl = document.getElementById('mlFpRateText');
        const auditBody = document.getElementById('calibrationAuditTableBody');

        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 8000);
        try {
            const resp = await fetch(`/api/ml/status?mode=${encodeURIComponent(mode)}`, { signal: controller.signal });
            if (!resp.ok) return;
            this._mlStatusLoaded = true;
            const data = await resp.json();

            const isActive = Boolean(data.ml_ready) || ['ACTIVE', 'READY'].includes(String(data.model_state || data.state || '').toUpperCase());
            const cleanCount = Number(data.sample_count ?? data.clean_windows ?? data.training_samples ?? 0);
            const minSamples = Number(data.min_samples ?? 60);

            if (badge) {
                badge.textContent = isActive ? `ACTIVE (${cleanCount} clean)` : `WARMUP (${cleanCount}/${minSamples})`;
                badge.classList.toggle('configured', isActive);
            }
            if (statusBarMl) {
                statusBarMl.textContent = isActive ? `ML: ACTIVE (${cleanCount})` : `ML: WARMUP (${cleanCount}/${minSamples})`;
            }

            const alphaVal = Number(data.ewma_alpha ?? data.active_alpha ?? data.alpha ?? 0.90);
            const zVal = Number(data.z_threshold ?? data.active_z_threshold ?? 3.50);
            if (paramsEl) {
                paramsEl.textContent = `${alphaVal.toFixed(2)} / ${zVal.toFixed(2)}`;
            }

            const fpRate = Number(data.fp_stats?.fp_rate ?? data.analyst_fp_rate ?? data.fp_rate ?? 0);
            const fpPct = fpRate <= 1 && fpRate > 0 ? fpRate * 100 : fpRate;
            if (fpEl) {
                fpEl.textContent = `${fpPct.toFixed(1)}%`;
            }

            const auditRows = Array.isArray(data.audit_log) ? data.audit_log : (Array.isArray(data.calibration_history) ? data.calibration_history : []);
            if (auditBody) {
                if (auditRows.length === 0) {
                    auditBody.innerHTML = '<tr><td colspan="5" style="text-align: center; color: var(--text-muted);">No calibration events recorded.</td></tr>';
                } else {
                    auditBody.innerHTML = auditRows.slice(0, 20).map(row => {
                        const rawTs = row.created_at_ms ?? row.timestamp;
                        const ts = rawTs ? new Date(rawTs).toLocaleString([], { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : (row.time || '--');
                        const src = row.source || row.engine || 'SYSTEM';
                        const rawAlpha = row.new_alpha ?? row.alpha;
                        const a = rawAlpha !== undefined && rawAlpha !== null ? Number(rawAlpha).toFixed(2) : '--';
                        const rawZ = row.new_z ?? row.z_threshold;
                        const z = rawZ !== undefined && rawZ !== null ? Number(rawZ).toFixed(2) : '--';
                        const rat = String(row.rationale || '--');
                        return `<tr><td>${ts}</td><td>${src}</td><td>${a}</td><td>${z}</td><td title="${rat.replace(/"/g, '&quot;')}" style="max-width: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${rat}</td></tr>`;
                    }).join('');
                }
            }
        } catch (e) {
            // Backend offline
        } finally {
            clearTimeout(timeoutId);
        }
    }

    async retrainMlBaseline() {
        const btn = document.getElementById('btnRetrainMl');
        const mode = this.getActiveModeParam();
        const app = window.nexusApp;
        const orig = btn ? btn.textContent : 'Retrain ML Baseline';
        if (btn) {
            btn.textContent = 'Retraining...';
            btn.disabled = true;
        }
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 8000);
        try {
            const resp = await fetch(`/api/ml/retrain?mode=${encodeURIComponent(mode)}`, { method: 'POST', signal: controller.signal });
            const data = await resp.json().catch(() => ({}));
            await this.loadMlStatus();
            if (app && app.opsConsole) {
                app.opsConsole.showToast('ML BASELINE', data.message || `Retrained adaptive ML baseline (${mode}).`, resp.ok ? 'success' : 'warning');
            }
        } catch (err) {
            const msg = (err && err.name === 'AbortError') ? 'Request timed out after 8s' : err.message;
            if (app && app.opsConsole) {
                app.opsConsole.showToast('ML RETRAIN ERROR', msg, 'danger');
            }
        } finally {
            clearTimeout(timeoutId);
            if (btn) {
                btn.textContent = orig;
                btn.disabled = false;
            }
        }
    }

    async runAiCalibrationAudit() {
        const btn = document.getElementById('btnAiCalibrateAudit');
        const previewBox = document.getElementById('aiCalibrationPreviewBox');
        const propAlpha = document.getElementById('propAlphaText');
        const propZ = document.getElementById('propZText');
        const propEngine = document.getElementById('propEngineText');
        const propRationale = document.getElementById('propRationaleText');
        const mode = this.getActiveModeParam();
        const app = window.nexusApp;
        const orig = btn ? btn.textContent : 'Run AI Calibration Audit';

        if (btn) {
            btn.textContent = 'Auditing...';
            btn.disabled = true;
        }
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 15000);
        try {
            const resp = await fetch(`/api/ml/calibrate-ai?mode=${encodeURIComponent(mode)}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ apply: false }),
                signal: controller.signal
            });
            const data = await resp.json();
            if (!resp.ok) {
                throw new Error(data.detail || `HTTP ${resp.status}`);
            }
            this.pendingCalibration = data;
            if (propAlpha) propAlpha.textContent = data.recommended_alpha !== undefined ? Number(data.recommended_alpha).toFixed(2) : '--';
            if (propZ) propZ.textContent = data.recommended_z_threshold !== undefined ? Number(data.recommended_z_threshold).toFixed(2) : '--';
            const engineName = data.engine_used || data.source;
            if (propEngine) propEngine.textContent = engineName ? `[${engineName}]` : '';
            if (propRationale) propRationale.textContent = data.rationale || 'No rationale provided.';
            if (previewBox) previewBox.style.display = 'block';
        } catch (err) {
            const msg = err && err.name === 'AbortError'
                ? 'AI Calibration Audit timed out after 15s.'
                : err.message;
            if (app && app.opsConsole) {
                app.opsConsole.showToast('CALIBRATION AUDIT ERROR', msg, 'danger');
            }
        } finally {
            clearTimeout(timeoutId);
            if (btn) {
                btn.textContent = orig;
                btn.disabled = false;
            }
        }
    }

    async applyProposedCalibration() {
        if (!this.pendingCalibration) return;
        const btn = document.getElementById('btnApplyCalibration');
        const previewBox = document.getElementById('aiCalibrationPreviewBox');
        const mode = this.getActiveModeParam();
        const app = window.nexusApp;

        if (btn) btn.disabled = true;
        try {
            const payload = {
                apply: true,
                recommended_alpha: this.pendingCalibration.recommended_alpha,
                recommended_z_threshold: this.pendingCalibration.recommended_z_threshold,
                rationale: this.pendingCalibration.rationale
            };

            const resp = await fetch(`/api/ml/calibrate-ai?mode=${encodeURIComponent(mode)}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });

            const data = await resp.json();
            if (!resp.ok) {
                throw new Error(data.detail || `HTTP ${resp.status}`);
            }

            if (previewBox) previewBox.style.display = 'none';
            this.pendingCalibration = null;

            const inAlpha = document.getElementById('inputAlpha');
            const inZ = document.getElementById('inputZScore');
            if (data.recommended_alpha !== undefined) {
                if (inAlpha) inAlpha.value = data.recommended_alpha;
                if (app) app.alpha = Number(data.recommended_alpha);
            }
            if (data.recommended_z_threshold !== undefined) {
                if (inZ) inZ.value = data.recommended_z_threshold;
                if (app) app.zThreshold = Number(data.recommended_z_threshold);
            }

            await this.loadMlStatus();
            if (app && app.opsConsole) {
                app.opsConsole.showToast('CALIBRATION APPLIED', `Applied Alpha=${data.recommended_alpha} / Z=${data.recommended_z_threshold} (${mode}).`, 'success');
            }
        } catch (err) {
            if (app && app.opsConsole) {
                app.opsConsole.showToast('CALIBRATION ERROR', err.message, 'danger');
            }
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async saveSettings() {
        const selProvider = document.getElementById('selectAiProvider');
        const selCloudModel = document.getElementById('selectCloudModel');
        const inCustomModel = document.getElementById('inputCustomCloudModel');
        const inApiKey = document.getElementById('inputApiKey');
        const inMaxWindows = document.getElementById('inputMaxWindows');
        const inPruneDays = document.getElementById('inputPruneDays');
        const inLlmUrl = document.getElementById('inputLlmUrl');
        const inLlmModel = document.getElementById('inputLlmModel');
        const inAlpha = document.getElementById('inputAlpha');
        const inZ = document.getElementById('inputZScore');
        const inFixed = document.getElementById('inputFixedThreshold');
        const inWarmup = document.getElementById('inputWarmup');

        const provider = selProvider ? selProvider.value : 'ollama';
        const ollamaUrl = inLlmUrl ? inLlmUrl.value.trim() : 'http://localhost:11434';
        const ollamaModel = inLlmModel ? inLlmModel.value.trim() : 'llama3.2';
        const activeModel = this.getSelectedModel();

        const apiKey = inApiKey ? inApiKey.value.trim() : '';

        const maxWindows = inMaxWindows ? inMaxWindows.value : '500';
        const pruneDays = inPruneDays ? inPruneDays.value : '7';
        const alpha = inAlpha ? parseFloat(inAlpha.value) || 0.12 : 0.12;
        const zScore = inZ ? parseFloat(inZ.value) || 3.5 : 3.5;
        const fixedThreshold = inFixed ? parseInt(inFixed.value, 10) || 5 : 5;
        const warmup = inWarmup ? parseInt(inWarmup.value, 10) || 30 : 30;

        const prevPruneDays = localStorage.getItem('nexus_prune_days');
        const selPermission = document.getElementById('selectAssistantPermission');
        const assistantPermission = selPermission ? selPermission.value : 'ask';

        // Store non-secret preferences only (never store API keys or PINs in localStorage)
        try {
            localStorage.removeItem('nexus_api_key');
            localStorage.setItem('nexus_assistant_permission', assistantPermission);
            if (inMaxWindows) localStorage.setItem('nexus_max_windows', maxWindows);
            if (inPruneDays) localStorage.setItem('nexus_prune_days', pruneDays);

            const settings = {
                maxWindows: parseInt(maxWindows, 10) || 500,
                pruneDays: parseInt(pruneDays, 10) || 7,
                llmUrl: ollamaUrl,
                llmModel: ollamaModel,
                alpha,
                zScore,
                fixedThreshold,
                warmup
            };
            localStorage.setItem('nexus_settings', JSON.stringify(settings));

            const activeMode = localStorage.getItem('nexus_active_mode') || 'SIMULATION';
            const profileKey = activeMode === 'LIVE' ? 'nexus_settings_live' : 'nexus_settings_sim';
            localStorage.setItem(profileKey, JSON.stringify(settings));
        } catch (e) {
            // Standalone fallback
        }

        // Send POST /api/settings with updated detector parameters
        try {
            await fetch('/api/settings', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    alpha: alpha,
                    z_threshold: zScore,
                    warmup_windows: warmup,
                    fixed_threshold: fixedThreshold
                })
            });
        } catch (e) {
            // Standalone fallback
        }

        // Save AI provider, model, and write-only vault key via POST /api/assistant/config
        const app = window.nexusApp;
        try {
            const vaultPayload = {
                active_provider: provider,
                active_model: activeModel,
                ollama_url: ollamaUrl,
                ollama_model: ollamaModel
            };
            if (apiKey) vaultPayload.api_key = apiKey;

            const cfgRes = await fetch('/api/assistant/config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(vaultPayload)
            });

            if (cfgRes.ok) {
                const cfgData = await cfgRes.json();
                if (inApiKey) inApiKey.value = '';
                this.applyVaultConfig(cfgData);
            }
        } catch (e) {
            // Backend offline
        }

        // If prune days changed, dispatch POST /api/telemetry/prune
        if (prevPruneDays !== null && prevPruneDays !== pruneDays) {
            const retentionHours = (parseInt(pruneDays, 10) || 7) * 24;
            try {
                await fetch('/api/telemetry/prune', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-Nexus-Key': 'nexus-local-dev-token'
                    },
                    body: JSON.stringify({ retention_hours: retentionHours })
                });
            } catch (e) {
                // Standalone fallback
            }
        }

        if (app && app.opsConsole) {
            app.opsConsole.showToast('SETTINGS SAVED', 'AI inference configuration, detector parameters, and retention policies updated.', 'success', 4000);
        }
    }

    async clearApiKey() {
        const selProvider = document.getElementById('selectAiProvider');
        const inApiKey = document.getElementById('inputApiKey');
        const provider = selProvider ? selProvider.value : 'ollama';
        const app = window.nexusApp;

        if (provider === 'ollama') {
            if (app && app.opsConsole) {
                app.opsConsole.showToast('KEY VAULT', 'Local Ollama does not use a cloud API key.', 'info');
            }
            return;
        }

        try {
            const resp = await fetch('/api/assistant/config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    clear_key_provider: provider
                })
            });

            if (resp.ok) {
                const cfgData = await resp.json();
                if (inApiKey) inApiKey.value = '';
                this.applyVaultConfig(cfgData);
                this.showVaultStatus(`Cleared stored API key for ${provider.toUpperCase()}.`, '#22c55e');
                if (app && app.opsConsole) {
                    app.opsConsole.showToast('KEY CLEARED', `Removed stored API key for ${provider.toUpperCase()}.`, 'info');
                }
            }
        } catch (err) {
            if (app && app.opsConsole) {
                app.opsConsole.showToast('VAULT ERROR', `Failed to clear key: ${err.message}`, 'danger');
            }
        }
    }

    showVaultStatus(message, color) {
        const statusContainer = document.getElementById('llmStatusContainer');
        const statusText = document.getElementById('llmStatusText');
        if (statusContainer) statusContainer.style.display = 'block';
        if (statusText) {
            statusText.style.color = color || 'var(--text-primary)';
            statusText.textContent = message;
        }
    }

    async testOnlineProvider() {
        const btn = document.getElementById('btnTestOnlineProvider');
        const selProvider = document.getElementById('selectAiProvider');
        const inKey = document.getElementById('inputApiKey');
        const provider = selProvider ? selProvider.value : 'ollama';

        if (provider === 'ollama') {
            this.showVaultStatus('[ONLINE: ERR] Select Gemini, Claude, or OpenAI above (or use Test Local Ollama).', '#f59e0b');
            const app = window.nexusApp;
            if (app && app.opsConsole) {
                app.opsConsole.showToast('ONLINE TEST', 'Select an online provider (Gemini, Claude, or OpenAI) first.', 'warning');
            }
            return;
        }

        const model = this.getSelectedModel();
        const apiKey = inKey ? inKey.value.trim() : '';
        const payload = { provider, model };
        if (apiKey) payload.api_key = apiKey;

        await this.runConnectionTest(btn, payload, 'ONLINE');
    }

    async testOfflineOllama() {
        const btn = document.getElementById('btnTestOfflineOllama');
        const inUrl = document.getElementById('inputLlmUrl');
        const inModel = document.getElementById('inputLlmModel');
        const baseUrl = inUrl ? inUrl.value.trim() : 'http://localhost:11434';
        const model = inModel ? inModel.value.trim() : 'llama3.2';

        await this.runConnectionTest(btn, { provider: 'ollama', base_url: baseUrl, model }, 'OLLAMA');
    }

    async runConnectionTest(btn, payload, labelPrefix) {
        const originalText = btn ? btn.textContent : 'Test Connection';
        if (btn) {
            btn.textContent = 'Pinging...';
            btn.disabled = true;
        }

        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 12000);
        try {
            const resp = await fetch('/api/assistant/test', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
                signal: controller.signal
            });

            const data = await resp.json();
            if (data.status === 'online') {
                const latency = data.latency_ms || 0;
                let color = '#22c55e';
                if (latency >= 500) {
                    color = '#ef4444';
                } else if (latency >= 100) {
                    color = '#f59e0b';
                }

                this.showVaultStatus(`[${labelPrefix}: OK] ${latency}ms latency | Model '${payload.model}': ${data.model_found !== false ? 'READY' : 'NOT FOUND'}`, color);

                if (btn) {
                    btn.textContent = `${labelPrefix}: OK (${latency}ms)`;
                    btn.style.color = color;
                    btn.style.borderColor = color;
                }

                const app = window.nexusApp;
                if (app && app.opsConsole) {
                    app.opsConsole.showToast(`${labelPrefix} ONLINE`, `${payload.provider.toUpperCase()} Online (${latency}ms) | Model '${payload.model}'`, 'success');
                }
            } else {
                const rawErr = (data && (data.error || data.detail)) ? String(data.error || data.detail).trim() : '';
                let errStr = rawErr || 'Endpoint unreachable (no error detail)';
                if (payload.provider !== 'ollama' && (errStr.includes('404') || errStr.toLowerCase().includes('no longer available'))) {
                    errStr += ' — Click "Fetch Models" to select an active model.';
                }
                this.showVaultStatus(`[${labelPrefix}: ERR] ${errStr}`, '#ef4444');
                if (btn) {
                    btn.textContent = `${labelPrefix}: ERR`;
                    btn.style.color = '#ef4444';
                    btn.style.borderColor = '#ef4444';
                }
                const app = window.nexusApp;
                if (app && app.opsConsole) {
                    app.opsConsole.showToast(`${labelPrefix} OFFLINE`, errStr, 'danger');
                }
            }
        } catch (err) {
            const isTimeout = Boolean(err && err.name === 'AbortError');
            const errStr = isTimeout
                ? 'Request timed out after 12s'
                : ((err && err.message) ? err.message : 'Network error reaching local backend');
            const statusTag = isTimeout ? 'TIMEOUT' : 'ERR';
            this.showVaultStatus(`[${labelPrefix}: ${statusTag}] ${errStr}`, '#ef4444');
            if (btn) {
                btn.textContent = `${labelPrefix}: ${statusTag}`;
                btn.style.color = '#ef4444';
                btn.style.borderColor = '#ef4444';
            }
            const app = window.nexusApp;
            if (app && app.opsConsole) {
                app.opsConsole.showToast(`${labelPrefix} OFFLINE`, `${payload.provider.toUpperCase()} Offline: ${errStr}`, 'danger');
            }
        } finally {
            clearTimeout(timeoutId);
            if (btn) {
                btn.disabled = false;
                setTimeout(() => {
                    btn.textContent = originalText;
                    btn.style.color = '';
                    btn.style.borderColor = '';
                }, 5000);
            }
        }
    }
}

// Global instance
window.SettingsManager = SettingsManager;
