// NEXUS AI: Modern Dark Analytics Console Coordinator (SnowUI Style)
// Enforces adaptive EWMA baselining, z-score anomaly detection, multi-signal correlation,
// operational status KPI metrics, stacked 4-signal visualization, incident triage playbooks,
// Lab Mode gating, CSV telemetry replay, and Operations console synchronization.

class WorkstationAudioRadar {
  constructor() {
    this.ctx = null;
    this.enabled = false;
  }
  init() {
    if (!this.ctx) {
      this.ctx = new (window.AudioContext || window.webkitAudioContext)();
    }
  }
  toggle() {
    this.init();
    this.enabled = !this.enabled;
    return this.enabled;
  }
  playThreatChirp(severity = "HIGH") {
    if (!this.enabled || !this.ctx) return;
    if (this.ctx.state === "suspended") this.ctx.resume();
    const osc = this.ctx.createOscillator();
    const gain = this.ctx.createGain();
    const now = this.ctx.currentTime;
    const freq = severity === "HIGH" ? 880 : 587;
    osc.type = "sine";
    osc.frequency.setValueAtTime(freq, now);
    osc.frequency.exponentialRampToValueAtTime(220, now + 0.08);
    gain.gain.setValueAtTime(0.08, now);
    gain.gain.exponentialRampToValueAtTime(0.001, now + 0.08);
    osc.connect(gain);
    gain.connect(this.ctx.destination);
    osc.start(now);
    osc.stop(now + 0.08);
  }
}
window.audioRadar = new WorkstationAudioRadar();

function setGlobalAudioState(enabled) {
    if (window.audioRadar) {
        window.audioRadar.init();
        window.audioRadar.enabled = enabled;
    }
    if (window.nexusApp && window.nexusApp.incidentManager) {
        window.nexusApp.incidentManager.audioEnabled = enabled;
    } else if (window.incidentManager) {
        window.incidentManager.audioEnabled = enabled;
    }

    const btnAudioStatus = document.getElementById('btnAudioToggle');

    if (btnAudioStatus) {
        btnAudioStatus.textContent = enabled ? 'SND: ON' : 'SND: OFF';
        btnAudioStatus.classList.toggle('active', enabled);
    }
}
window.setGlobalAudioState = setGlobalAudioState;

class NexusApp {
    constructor() {
        this.mode = 'SIMULATION'; // 'SIMULATION', 'LIVE', or 'REPLAY'
        this.running = false;
        this.timer = null;

        // Lab Mode toggle (hides attack injection, labelling, hyperparameter tuning, and reset by default)
        this.labMode = false;

        // Statistical and detection parameters (defaults per Appendix A)
        this.alpha = 0.9;
        this.zThreshold = 3.5;
        this.fixedThreshold = 5;
        this.warmupWindows = 30;
        this.stdDevFloor = 0.7;
        this.cooldownWindows = 8;
        this.isWarmup = true;

        // Ground-truth labelling state (FR-13)
        this.activeAttackLabelling = false;
        this.syntheticBurstRemaining = 0;
        this.syntheticBurstType = null;

        // Pipeline state counters
        this.windowCount = 0;
        this.sessionWindowCount = 0;
        this.nfcCount = 0;
        this.lastEventWindow = -999;
        this.eventCounter = 0;
        this.allWindows = [];
        this.allEvents = [];
        this.operatorFalsePositives = new Set();
        this.ledgerOffset = 0;
        this.ledgerPageSize = 100;
        this.ledgerTotalCount = 0;
        this.telemetryTableDirty = false;
        this._hydrateToken = 0;
        this._initialHydratePromise = null;
        this._hydrateAbortController = null;
        this._phase2Loading = false;
        this._ledgerPageToken = 0;
        this._ledgerPageAbortController = null;
        this._vscrollRows = null;
        this._vscrollRowHeight = 22;

        // Error counters
        this.serialErrorCount = 0;
        this.droppedFramesCount = 0;
        this.overflowCount = 0;
        this.nfcTimer = null;

        // Scanning strategy state
        this.scanMode = 'ROUND-ROBIN';
        this.primaryChannel = 6;
        this.scanPlanDeployed = false;

        // Onboard NVS Flash AP Whitelist (seed demo entry strictly in Simulation mode)
        const initMode = localStorage.getItem('nexus_active_mode') || 'SIMULATION';
        this.nvsWhitelist = initMode === 'SIMULATION'
            ? [{ ssid: 'Campus-Corp-Secure', bssid: '00:14:2D:E1:92:40' }]
            : [];

        // Web Serial MicroSD download transfer state
        this.sdTransfer = { active: false, file: null, buffer: '' };

        // Replay Mode State
        this.replayWindows = [];
        this.replayIndex = 0;
        this.replaySpeedMs = 1000;
        this.replayTimer = null;

        // Monitored features and running baselines
        this.features = ['deauth', 'mgmt', 'ble', 'rogue'];
        this.baselines = {
            deauth: { mean: 0.0, variance: 1.0, initialized: false },
            mgmt:   { mean: 80.0, variance: 4.0, initialized: false },
            ble:    { mean: 25.0, variance: 4.0, initialized: false },
            rogue:  { mean: 0.0, variance: 0.1, initialized: false }
        };
        this.recentFlags = [];

        // Subsystems (guarded so an optional element or offline endpoint never halts init)
        try { this.chart = new TelemetryChart('telemetryChart'); } catch (e) { this.chart = null; }
        try { this.incidentManager = new IncidentManager(); } catch (e) { this.incidentManager = null; }
        try { this.assistant = new NexusAssistant(); } catch (e) { this.assistant = null; }
        try { this.opsConsole = new OpsConsoleManager(); } catch (e) { this.opsConsole = null; }

        try {
            this.tableManager = new TelemetryTableManager({
                telemetryTbodyId: 'rawTelemetryBody',
                alertsTbodyId: 'alertsTableBody',
                evidenceContainerId: 'evidenceView',
                explanationContainerId: 'explanationView',
                eventTagId: 'evidenceEventTag',
                comparisonTbodyId: 'detectorComparisonBody',
                evalFootnoteId: 'evalSummaryFootnote'
            });
        } catch (e) {
            this.tableManager = null;
        }

        try {
            this.serialReceiver = new WebSerialReceiver({
                onWindow: (payload) => this.handleTelemetryWindow(payload, 'live (serial)'),
                onControl: (payload) => this.handleSerialControl(payload),
                onStateChange: (state) => this.handleSerialStateChange(state),
                onError: (errInfo) => this.handleSerialError(errInfo)
            });
        } catch (e) {
            this.serialReceiver = null;
        }

        this.initDOM();
    }

    getApiBase() {
        return window.location.port === '8000' ? '' : 'http://127.0.0.1:8000';
    }

    applyTheme(theme, persistRemote = false) {
        const normalized = theme === 'light' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', normalized);
        localStorage.setItem('nexus_theme', normalized);
        const btn = document.getElementById('btnToggleTheme');
        if (btn) {
            btn.textContent = normalized === 'light' ? 'Theme: Light' : 'Theme: Dark';
        }
        if (this.chart) this.chart.render();
        const benchPanel = document.getElementById('panel-benchmark');
        if (benchPanel && (benchPanel.classList.contains('active') || benchPanel.style.display === 'flex')) {
            this.renderThresholdSweepChart();
        }
        if (persistRemote) {
            fetch(`${this.getApiBase()}/api/ui-prefs`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ theme: normalized })
            }).catch(() => {});
        }
    }

    toggleTheme() {
        const current = document.documentElement.getAttribute('data-theme') || localStorage.getItem('nexus_theme') || 'dark';
        this.applyTheme(current === 'light' ? 'dark' : 'light', true);
    }

    initDOM() {
        // Classic Workstation Property Sheet Tab Switcher
        this.switchTab = (tabId) => {
            const tabs = document.querySelectorAll('.sheet-tab-strip .sheet-tab');
            tabs.forEach(tab => {
                const isActive = tab.dataset.tab === tabId;
                tab.classList.toggle('active', isActive);
                tab.setAttribute('aria-selected', isActive ? 'true' : 'false');
            });

            const panels = document.querySelectorAll('.workstation-sheet .tab-panel');
            panels.forEach(panel => {
                const isTarget = panel.id === `panel-${tabId}`;
                panel.classList.toggle('active', isTarget);
                panel.style.display = isTarget ? 'flex' : 'none';
            });

            if (tabId === 'benchmark') {
                this.computeAndRenderDetectorMetrics();
                this.renderThresholdSweepChart();
                if (this.evaluationManager) this.evaluationManager.loadAblationTable();
            } else if (tabId === 'rf-matrix') {
                requestAnimationFrame(() => {
                    if (this.chart) {
                        this.chart.resize();
                        this.chart.render();
                    }
                });
            } else if (tabId === 'telemetry') {
                if (this.telemetryTableDirty) {
                    this.telemetryTableDirty = false;
                    this.renderTelemetryPage(this.ledgerOffset);
                }
            } else if (tabId === 'incidents') {
                const incPane = document.getElementById('incidentsTableContainer');
                if (incPane) incPane.style.display = 'flex';
                if (this.incidentManager) this.incidentManager.renderIncidentsTable();
            } else if (tabId === 'settings') {
                this.loadSettings();
            }
        };

        // Backward compatibility router
        this.setSidebarActive = (viewName) => {
            if (viewName === 'overview') this.switchTab('rf-matrix');
            else if (viewName === 'incidents') this.switchTab('incidents');
            else if (viewName === 'telemetry') this.switchTab('telemetry');
            else if (viewName === 'benchmark') this.switchTab('benchmark');
            else if (viewName === 'settings') this.switchTab('settings');
        };

        // Bind Property Sheet Tabs
        document.querySelectorAll('.sheet-tab-strip .sheet-tab').forEach(tab => {
            tab.onclick = () => {
                const tabId = tab.dataset.tab;
                if (tabId) this.switchTab(tabId);
            };
        });

        // Classic Menu Bar Action Handlers
        const bindMenu = (elemId, action) => {
            const el = document.getElementById(elemId);
            if (el) el.onclick = (e) => {
                e.preventDefault();
                action();
                document.querySelectorAll('.menu-item').forEach(m => m.classList.remove('active'));
            };
        };

        // Wire top menubar items and dropdowns
        document.querySelectorAll('.menu-item').forEach(menuItem => {
            menuItem.addEventListener('click', (e) => {
                if (e.target.closest('.menu-action')) {
                    menuItem.classList.remove('active');
                    return;
                }
                const menuKey = menuItem.dataset.menu;
                if (menuKey === 'capture' || menuKey === 'view') this.switchTab('rf-matrix');
                else if (menuKey === 'triage') this.switchTab('incidents');
                else if (menuKey === 'benchmark') this.switchTab('benchmark');

                const wasActive = menuItem.classList.contains('active');
                document.querySelectorAll('.menu-item').forEach(m => m.classList.remove('active'));
                if (!wasActive) {
                    menuItem.classList.add('active');
                }
            });
        });

        // Global click-away dismissal for top menubar dropdowns
        window.addEventListener('click', (e) => {
            if (!e.target.closest('.menu-item')) {
                document.querySelectorAll('.menu-item').forEach(m => m.classList.remove('active'));
            }
        });

        // File Menu
        bindMenu('menuExportCsv', () => { this.triggerExportCsv(); });
        bindMenu('menuExportJson', () => { this.triggerExportJson(); });
        bindMenu('menuLoadCsv', () => {
            const inputCsv = document.getElementById('inputCsvReplay');
            if (inputCsv) inputCsv.click();
        });
        bindMenu('menuPurgeDb', () => {
            const modalReset = document.getElementById('resetConfirmModal');
            if (modalReset) modalReset.style.display = 'flex';
        });

        // Capture Menu
        bindMenu('menuModeSim', () => this.setMode('SIMULATION'));
        bindMenu('menuModeLive', () => this.setMode('LIVE'));
        bindMenu('menuModeReplay', () => this.setMode('REPLAY'));
        bindMenu('menuStartPause', () => this.toggleRun());
        bindMenu('menuConnectSerial', () => this.connectSerial());

        // View Menu
        bindMenu('menuViewRf', () => this.switchTab('rf-matrix'));
        bindMenu('menuViewIncidents', () => this.switchTab('incidents'));
        bindMenu('menuViewLedger', () => this.switchTab('telemetry'));
        bindMenu('menuViewBenchmark', () => this.switchTab('benchmark'));
        bindMenu('menuViewSettings', () => this.switchTab('settings'));
        bindMenu('menuToggleAssistant', () => this.assistant.toggleDrawer());
        bindMenu('menuToggleAudio', () => this.incidentManager.toggleAudio());
        bindMenu('menuToggleTheme', () => this.toggleTheme());

        // Triage Menu
        bindMenu('menuAcknowledgeAll', async () => {
            if (!this.incidentManager) return;
            const ids = this.incidentManager.incidents.filter(i => i.status === 'OPEN').map(i => i.id);
            if (ids.length === 0) {
                if (this.opsConsole) {
                    this.opsConsole.showToast('TRIAGE', 'No open incidents to acknowledge.', 'info');
                }
                return;
            }

            try {
                const dbMode = this.mode === 'SIMULATION' ? 'simulation' : 'live';
                const resp = await fetch(`${this.getApiBase()}/api/incidents/batch-status?mode=${dbMode}`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        incident_ids: ids,
                        status: 'ACKNOWLEDGED'
                    })
                });

                if (resp.ok) {
                    const res = await resp.json();
                    this.incidentManager.incidents.forEach(inc => {
                        if (ids.includes(inc.id)) {
                            inc.status = 'ACKNOWLEDGED';
                        }
                    });
                    this.incidentManager.unacknowledgedCount = 0;
                    this.incidentManager.updateKpiCard();
                    this.incidentManager.renderIncidentsTable();
                    if (this.incidentManager.selectedIncident && ids.includes(this.incidentManager.selectedIncident.id)) {
                        this.incidentManager.renderDefensivePlaybook(this.incidentManager.selectedIncident);
                    }
                    if (this.opsConsole) {
                        this.opsConsole.showToast('TRIAGE', `Acknowledged ${res.updated_count !== undefined ? res.updated_count : ids.length} incidents in database.`, 'success');
                    }
                } else {
                    if (this.opsConsole) {
                        this.opsConsole.showToast('TRIAGE ERROR', `Batch acknowledgment failed with status ${resp.status}.`, 'danger');
                    }
                }
            } catch (err) {
                if (this.opsConsole) {
                    this.opsConsole.showToast('TRIAGE ERROR', `Network communication error: ${err.message}`, 'danger');
                }
            }
        });
        bindMenu('menuLearnEnv', () => this.incidentManager.learnEnvironment());
        bindMenu('menuExportReport', () => {
            if (this.opsConsole) this.opsConsole.exportComplianceReport();
        });

        // Benchmark Menu
        bindMenu('menuRunSweep', () => {
            this.switchTab('benchmark');
            this.renderThresholdSweepChart();
        });
        bindMenu('menuToggleLab', () => this.toggleLabMode());
        bindMenu('menuRunDemoScenario', () => {
            this.switchTab('rf-matrix');
            if (this.opsConsole) this.opsConsole.runDemoScenario();
        });

        // Help Menu
        const modalSpecs = document.getElementById('modalSysSpecs');
        const closeSpecs = () => { if (modalSpecs) modalSpecs.style.display = 'none'; };
        const btnCloseSpecs = document.getElementById('btnCloseSysSpecsModal');
        const btnDismissSpecs = document.getElementById('btnDismissSysSpecsModal');
        if (btnCloseSpecs) btnCloseSpecs.onclick = closeSpecs;
        if (btnDismissSpecs) btnDismissSpecs.onclick = closeSpecs;

        bindMenu('menuHelpSpecs', async () => {
            if (modalSpecs) modalSpecs.style.display = 'flex';
            try {
                const [resStatus, resDb] = await Promise.all([
                    fetch('/api/status').then(r => r.ok ? r.json() : null),
                    fetch('/api/database/status').then(r => r.ok ? r.json() : null)
                ]);
                if (resStatus) {
                    const elConn = document.getElementById('specConnectionState');
                    const elWins = document.getElementById('specProcessedWindows');
                    if (elConn) elConn.textContent = resStatus.connection_state || this.mode;
                    if (elWins) elWins.textContent = `${resStatus.windows_processed || this.windowCount || 0} windows`;
                }
                if (resDb) {
                    const elJour = document.getElementById('specSqliteJournal');
                    const elSync = document.getElementById('specSqliteSync');
                    if (elJour && resDb.journal_mode) elJour.textContent = `WAL Mode (PRAGMA journal_mode=${resDb.journal_mode.toUpperCase()})`;
                    if (elSync && resDb.synchronous !== undefined) elSync.textContent = `${resDb.synchronous} (PRAGMA synchronous=${resDb.synchronous})`;
                }
                const elUart = document.getElementById('specUartLink');
                if (elUart) {
                    elUart.textContent = (this.serial && this.serial.isConnected) ? 'Connected (Web Serial 115200 8-N-1)' : 'Ready (Web Serial 115200 8-N-1)';
                }
                const elCh = document.getElementById('specActiveChannel');
                if (elCh) {
                    const selCh = document.getElementById('selectPrimaryChannel');
                    const chVal = (selCh && selCh.value !== 'auto') ? selCh.value : '6';
                    elCh.textContent = `Channel ${chVal} (Auto-detected 2.437 GHz)`;
                }
            } catch (e) {
                // Standalone fallback
            }
        });

        bindMenu('menuHelpMitre', () => {
            if (this.opsConsole && typeof this.opsConsole.highlightMitreTechniques === 'function') {
                this.opsConsole.highlightMitreTechniques();
            }
            this.showWin32Dialog('MITRE ATT&CK Wireless Threat Cross-Reference', `
                <div style="line-height: 1.5; font-size: 11px;">
                    <div style="color: var(--text-muted); margin-bottom: 8px;">Passive RF Telemetry Detector Mapping (802.11 &amp; BLE)</div>
                    <table class="specs-table font-mono" style="width: 100%; border-collapse: collapse;">
                        <thead>
                            <tr>
                                <th style="text-align: left; padding: 4px 6px; border-bottom: 1px solid var(--border-subtle);">Technique ID</th>
                                <th style="text-align: left; padding: 4px 6px; border-bottom: 1px solid var(--border-subtle);">Threat Vector</th>
                                <th style="text-align: left; padding: 4px 6px; border-bottom: 1px solid var(--border-subtle);">NEXUS Detector</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr><td style="padding: 4px 6px;">T1498.001</td><td style="padding: 4px 6px;">Deauth Flood</td><td style="padding: 4px 6px;">EWMA Deauth Z-Score (&ge; 3.5&sigma;)</td></tr>
                            <tr><td style="padding: 4px 6px;">T1499</td><td style="padding: 4px 6px;">Management Frame Flood</td><td style="padding: 4px 6px;">Mgmt Frame Rate Anomaly</td></tr>
                            <tr><td style="padding: 4px 6px;">T1584</td><td style="padding: 4px 6px;">Rogue AP / Evil Twin</td><td style="padding: 4px 6px;">BSSID Allowlist &amp; Rogue Counter</td></tr>
                            <tr><td style="padding: 4px 6px;">T1557</td><td style="padding: 4px 6px;">Adversary-in-the-Middle</td><td style="padding: 4px 6px;">RSSI Shift + Multi-Signal Correlation</td></tr>
                            <tr><td style="padding: 4px 6px;">T1040</td><td style="padding: 4px 6px;">BLE Advertising/Sniffing</td><td style="padding: 4px 6px;">BLE Adv Burst Deviation</td></tr>
                        </tbody>
                    </table>
                </div>
            `);
        });

        bindMenu('menuHelpAbout', () => {
            this.showWin32Dialog('About NEXUS AI Defensive Cyber-Workstation', `
                <div style="line-height: 1.6; font-size: 11px;">
                    <div style="font-weight: bold; font-size: 12px; color: var(--accent-sky); margin-bottom: 6px;">NEXUS AI Workstation &bull; Production Release 2026.11</div>
                    <div style="color: var(--text-muted); margin-bottom: 10px;">Passive Defensive RF Sniffer &amp; Anomaly Detection System</div>
                    <table class="specs-table font-mono" style="margin-bottom: 10px; width: 100%;">
                        <tr><td>SYSTEM VERSION</td><td>v1.4.0 (ESP-IDF v5.1 + Web Serial API)</td></tr>
                        <tr><td>MATHEMATICAL ENGINE</td><td>Adaptive EWMA (α=0.12) + 3.5σ Dynamic Deviation</td></tr>
                        <tr><td>CORRELATION</td><td>Multi-Signal Rule Engine (Deauth, Mgmt, RSSI, Rogue AP)</td></tr>
                        <tr><td>LOCAL STORAGE</td><td>SQLite3 Embedded (WAL Mode, synchronous=NORMAL)</td></tr>
                        <tr><td>ARCHITECTURE</td><td>Classic Cyber-Workstation / High-Density Instrument</td></tr>
                    </table>
                    <div style="color: var(--text-muted); font-size: 11px;">Author: Major Project Engineering Team. Zero cloud dependency. Strict telemetry isolation.</div>
                </div>
            `);
        });

        // Keyboard Shortcuts (Workstation Hotkeys)
        window.addEventListener('keydown', (e) => {
            if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT' || e.target.isContentEditable) return;

            if (e.key === 'F1') { e.preventDefault(); this.switchTab('rf-matrix'); }
            else if (e.key === 'F2') { e.preventDefault(); this.switchTab('incidents'); }
            else if (e.key === 'F3') { e.preventDefault(); this.switchTab('telemetry'); }
            else if (e.key === 'F4') { e.preventDefault(); this.switchTab('benchmark'); }
            else if (e.key === 'F5') { e.preventDefault(); this.switchTab('settings'); }
            else if (e.ctrlKey && (e.key === 'k' || e.key === 'K')) { e.preventDefault(); this.assistant.toggleDrawer(); }
            else if (e.ctrlKey && (e.key === 'e' || e.key === 'E')) { e.preventDefault(); this.triggerExportCsv(); }
            else if (e.ctrlKey && (e.key === 'j' || e.key === 'J')) { e.preventDefault(); this.triggerExportJson(); }
            else if (e.key === 'Delete') {
                e.preventDefault();
                const modalReset = document.getElementById('resetConfirmModal');
                if (modalReset) modalReset.style.display = 'flex';
            }
            else if (e.key === ' ' || e.code === 'Space') { e.preventDefault(); this.toggleRun(); }
        });

        // CRT Phosphor Signal Selector Toggles (Tab 1)
        const bindTraceToggle = (elemId, trackKey) => {
            const chk = document.getElementById(elemId);
            if (chk && this.chart) {
                chk.onchange = () => {
                    const track = this.chart.tracks.find(t => t.key === trackKey);
                    if (track) {
                        track.hidden = !chk.checked;
                        this.chart.render();
                    }
                };
            }
        };
        bindTraceToggle('chkTraceDeauth', 'deauth');
        bindTraceToggle('chkTraceMgmt', 'mgmt');
        bindTraceToggle('chkTraceBle', 'ble');
        bindTraceToggle('chkTraceRogue', 'rogue');

        const chkEnvelope = document.getElementById('chkTraceEnvelope');
        if (chkEnvelope && this.chart) {
            chkEnvelope.onchange = () => {
                this.chart.hideEnvelope = !chkEnvelope.checked;
                this.chart.render();
            };
        }

        // Time Range Dropdown Selector
        const selRange = document.getElementById('selectTimeRange');
        if (selRange && this.chart) {
            selRange.onchange = () => {
                this.chart.maxPoints = parseInt(selRange.value, 10) || 65;
                this.chart.render();
            };
        }

        // Mode switching (Simulation vs Live vs Replay)
        document.getElementById('btnModeSim').onclick = () => this.setMode('SIMULATION');
        document.getElementById('btnModeLive').onclick = () => this.setMode('LIVE');
        const btnModeReplay = document.getElementById('btnModeReplay');
        if (btnModeReplay) {
            btnModeReplay.onclick = () => this.setMode('REPLAY');
        }

        // Lab Mode Toggle Switch
        const btnToggleLab = document.getElementById('btnToggleLabMode');
        if (btnToggleLab) {
            btnToggleLab.onclick = () => this.toggleLabMode();
        }

        // Win2K Light / Dark Theme Switcher
        const localTheme = localStorage.getItem('nexus_theme');
        const savedTheme = localTheme || 'dark';
        this.applyTheme(savedTheme, false);
        if (!localTheme) {
            fetch(`${this.getApiBase()}/api/ui-prefs`)
                .then(res => res.ok ? res.json() : null)
                .then(data => {
                    if (data && data.theme) {
                        this.applyTheme(data.theme, false);
                    }
                })
                .catch(() => {});
        }
        const btnToggleTheme = document.getElementById('btnToggleTheme');
        if (btnToggleTheme) {
            btnToggleTheme.onclick = () => this.toggleTheme();
        }

        // Navigation and primary controls
        document.getElementById('btnStartPause').onclick = () => this.toggleRun();
        document.getElementById('btnConnectSerial').onclick = () => this.connectSerial();

        // Lab Mode Database Purge with Two-Step Confirmation Modal
        const btnResetLab = document.getElementById('btnResetLab');
        const modalReset = document.getElementById('resetConfirmModal');
        const btnCancelReset = document.getElementById('btnCancelResetModal');
        const btnConfirmReset = document.getElementById('btnConfirmResetModal');

        if (btnResetLab && modalReset) {
            btnResetLab.onclick = () => { modalReset.style.display = 'flex'; };
        }
        if (btnCancelReset && modalReset) {
            btnCancelReset.onclick = () => { modalReset.style.display = 'none'; };
        }
        if (btnConfirmReset && modalReset) {
            btnConfirmReset.onclick = async () => {
                modalReset.style.display = 'none';
                this.reset();
                const dbMode = this.mode === 'SIMULATION' ? 'simulation' : 'live';
                let resetOk = false;
                try {
                    const resp = await fetch(`${this.getApiBase()}/api/telemetry/reset?mode=${dbMode}`, {
                        method: 'POST',
                        headers: {
                            'Content-Type': 'application/json',
                            'X-Nexus-Key': 'nexus-local-dev-token'
                        }
                    });
                    resetOk = resp.ok;
                } catch (err) {
                    // Non-blocking: fail quietly if backend offline
                }
                if (resetOk && this.settingsManager) {
                    if (typeof this.settingsManager.loadMlStatus === 'function') {
                        this.settingsManager.loadMlStatus();
                    }
                    if (typeof this.settingsManager.refreshDatabaseStatus === 'function') {
                        this.settingsManager.refreshDatabaseStatus();
                    }
                }
                if (dbMode === 'live' && this.serialReceiver && this.serialReceiver.port && this.serialReceiver.sendSerialCommand) {
                    await this.serialReceiver.sendSerialCommand({ cmd: 'win_reset' });
                }
                if (this.opsConsole) {
                    const msg = resetOk
                        ? `Historical telemetry, baselines, and alerts purged from local state and ${dbMode} SQLite.`
                        : 'Local state purged (backend SQLite reset unreachable or failed).';
                    this.opsConsole.showToast('DATABASE PURGED', msg, 'warning', 5000);
                }
            };
        }

        // Ground-truth attack labelling toggle (FR-13)
        const btnLabelAttack = document.getElementById('btnLabelAttack');
        if (btnLabelAttack) {
            btnLabelAttack.onclick = () => this.toggleAttackLabelling();
        }

        // Synthetic attack injectors (Lab Mode)
        const btnInjDeauth = document.getElementById('btnInjectDeauth');
        if (btnInjDeauth) btnInjDeauth.onclick = () => this.triggerSyntheticAttack('deauth');
        const btnInjRogue = document.getElementById('btnInjectRogue');
        if (btnInjRogue) btnInjRogue.onclick = () => this.triggerSyntheticAttack('rogue');
        const btnInjBle = document.getElementById('btnInjectBle');
        if (btnInjBle) btnInjBle.onclick = () => this.triggerSyntheticAttack('ble');

        // Empirical Threshold Sweep Trigger
        const btnRunSweep = document.getElementById('btnRunSweep');
        if (btnRunSweep) {
            btnRunSweep.onclick = () => {
                this.renderThresholdSweepChart();
                if (this.opsConsole) {
                    this.opsConsole.showToast('SWEEP COMPUTED', 'Empirical threshold sweep updated across Z = 2.0\u03C3 to 5.0\u03C3 from stored telemetry.', 'success', 4000);
                }
            };
        }

        // Data export actions
        const btnExpJson = document.getElementById('btnExportJson');
        if (btnExpJson) btnExpJson.onclick = () => { this.triggerExportJson(); };
        const btnExpCsv = document.getElementById('btnExportCsv');
        if (btnExpCsv) btnExpCsv.onclick = () => { this.triggerExportCsv(); };

        // Replay Mode Controls
        const btnLoadCsv = document.getElementById('btnLoadCsv');
        const btnClearCsv = document.getElementById('btnClearCsv');
        const inputCsv = document.getElementById('inputCsvReplay');
        if (btnLoadCsv && inputCsv) {
            btnLoadCsv.onclick = () => inputCsv.click();
            inputCsv.onchange = (e) => this.handleCsvFileSelected(e);
        }
        if (btnClearCsv) {
            btnClearCsv.onclick = () => this.clearReplayCsv();
        }
        const btnReplayPlay = document.getElementById('btnReplayPlayPause');
        if (btnReplayPlay) {
            btnReplayPlay.onclick = () => this.toggleReplayPlayback();
        }
        document.querySelectorAll('.replay-speed-btn').forEach(btn => {
            btn.onclick = (e) => {
                document.querySelectorAll('.replay-speed-btn').forEach(b => b.classList.remove('active'));
                e.target.classList.add('active');
                const speed = parseFloat(e.target.dataset.speed) || 1.0;
                this.replaySpeedMs = Math.round(1000 / speed);
                if (this.replayTimer) {
                    clearInterval(this.replayTimer);
                    this.startReplayLoop();
                }
            };
        });
        const scrubber = document.getElementById('replayScrubber');
        if (scrubber) {
            scrubber.oninput = (e) => {
                this.replayIndex = parseInt(e.target.value, 10) || 0;
                this.updateReplayProgressText();
            };
            scrubber.onchange = (e) => this.handleReplayScrub(parseInt(e.target.value, 10) || 0);
        }

        this.initSettings();

        // Scanning Strategy Controls
        const selScanMode = document.getElementById('selectScanMode');
        const selPriCh = document.getElementById('selectPrimaryChannel');
        const inDwell = document.getElementById('inputDwellTiming');
        const btnDeployPlan = document.getElementById('btnDeployScanPlan');

        if (selScanMode) {
            selScanMode.onchange = (e) => {
                const isAdaptive = e.target.value === 'adaptive';
                if (selPriCh) selPriCh.disabled = !isAdaptive;
                if (inDwell) {
                    inDwell.value = isAdaptive
                        ? '1700ms Primary (85%) / 50ms Off-Ch (15%)'
                        : '100ms per channel (Uniform 1–13)';
                }
            };
        }

        if (btnDeployPlan) {
            btnDeployPlan.onclick = () => this.deployScanPlan();
        }

        // Onboard NVS Flash AP Whitelist Controls
        const btnScanAps = document.getElementById('btnScanDiscoveredAps');
        const selectDiscoveredAp = document.getElementById('selectDiscoveredAp');
        if (btnScanAps) {
            btnScanAps.onclick = () => this.scanDiscoveredAps();
        }
        if (selectDiscoveredAp) {
            selectDiscoveredAp.onchange = () => {
                const opt = selectDiscoveredAp.options[selectDiscoveredAp.selectedIndex];
                if (!opt || !opt.value) return;
                const ssidInput = document.getElementById('inputWhitelistSsid');
                const bssidInput = document.getElementById('inputWhitelistBssid');
                if (ssidInput) ssidInput.value = opt.dataset.ssid || '';
                if (bssidInput) bssidInput.value = opt.value;
            };
        }

        // Tab 3 Trusted AP Allowlist Live Serial Scan Controls
        const btnScanTrustedAps = document.getElementById('btnScanTrustedAps');
        const selectTrustedDiscoveredAp = document.getElementById('selectTrustedDiscoveredAp');
        if (btnScanTrustedAps) {
            btnScanTrustedAps.onclick = () => this.scanDiscoveredAps();
        }
        if (selectTrustedDiscoveredAp) {
            selectTrustedDiscoveredAp.onchange = () => {
                const opt = selectTrustedDiscoveredAp.options[selectTrustedDiscoveredAp.selectedIndex];
                if (!opt || !opt.value) return;
                const bssidInput = document.getElementById('inputNewBssid');
                const ssidInput = document.getElementById('inputNewSsid');
                const chInput = document.getElementById('inputNewChannel');
                if (bssidInput) bssidInput.value = opt.value;
                if (ssidInput) ssidInput.value = opt.dataset.ssid || '';
                if (chInput) chInput.value = opt.dataset.ch || '';
            };
        }

        const btnCommitWl = document.getElementById('btnCommitWhitelist');
        const btnPurgeWl = document.getElementById('btnPurgeWhitelist');
        if (btnCommitWl) {
            btnCommitWl.onclick = () => this.commitNvsWhitelist();
        }
        if (btnPurgeWl) {
            btnPurgeWl.onclick = () => this.purgeNvsWhitelist();
        }
        this.renderNvsWhitelistTable();
        this.updateNvsWhitelistStatus();

        // ESP32 MicroSD Black-Box Log Controls
        const btnSdCheck = document.getElementById('btnSdCheck');
        const btnSdJsonl = document.getElementById('btnSdDownloadJsonl');
        const btnSdCsv = document.getElementById('btnSdDownloadCsv');
        const btnSdDelete = document.getElementById('btnSdDelete');
        if (btnSdCheck) btnSdCheck.onclick = () => this.checkSdStatus();
        if (btnSdJsonl) btnSdJsonl.onclick = () => this.startSdDownload('jsonl');
        if (btnSdCsv) btnSdCsv.onclick = () => this.startSdDownload('csv');
        if (btnSdDelete) btnSdDelete.onclick = () => this.confirmDeleteSdLogs();
        this.initMitreCardDrilldown();

        // Synthetic Workstation Audio Radar Toggle (Status Bar)
        const btnAudioToggle = document.getElementById('btnAudioToggle');
        if (btnAudioToggle) {
            btnAudioToggle.onclick = () => {
                const current = window.audioRadar ? window.audioRadar.enabled : false;
                setGlobalAudioState(!current);
                if (this.opsConsole) {
                    this.opsConsole.showToast('AUDIO RADAR', `Threat Chirp Synthesizer: ${!current ? 'ACTIVE' : 'MUTED'}`, 'info');
                }
            };
        }
        setGlobalAudioState(false);

        // Reload Depth Selector & Hydration Button
        const selReloadDepth = document.getElementById('selectReloadDepth');
        if (selReloadDepth) {
            let savedDepth = localStorage.getItem('nexus_reload_depth');
            if (savedDepth === '65') {
                savedDepth = '50';
                localStorage.setItem('nexus_reload_depth', '50');
            } else if (savedDepth === '0') {
                savedDepth = '100';
                localStorage.setItem('nexus_reload_depth', '100');
            }
            if (savedDepth !== null) selReloadDepth.value = savedDepth;
            selReloadDepth.onchange = () => {
                if (this.mode === 'REPLAY') return;
                const newDepth = parseInt(selReloadDepth.value, 10);
                localStorage.setItem('nexus_reload_depth', selReloadDepth.value);
                if (newDepth > 0 && this.allWindows.length >= newDepth) {
                    this._hydrateToken = (this._hydrateToken || 0) + 1;
                    if (this._hydrateAbortController) {
                        this._hydrateAbortController.abort();
                        this._hydrateAbortController = null;
                    }
                    this.allWindows = this.allWindows.slice(this.allWindows.length - newDepth);
                    this.rebuildChartFromWindows(this.allWindows);
                    this.syncAnomalyAlertsLogFromWindows();
                    this.ledgerOffset = 0;
                    this.allWindowsHydratedAll = false;
                    const telemetryPanel = document.getElementById('panel-telemetry');
                    const isTelemetryActive = Boolean(
                        telemetryPanel && (telemetryPanel.classList.contains('active') || getComputedStyle(telemetryPanel).display !== 'none')
                    );
                    if (isTelemetryActive) {
                        this.telemetryTableDirty = false;
                        this.renderTelemetryPage(0);
                    } else {
                        this.telemetryTableDirty = true;
                    }
                    this.updateOperationalKpis();
                    this.updateNodeHealthCard();
                    if (this.opsConsole) {
                        this.opsConsole.showToast('HISTORY SLICED', `Telemetry window depth reduced to ${this.allWindows.length} in memory.`, 'info');
                    }
                } else {
                    this.hydrateFromBackend().then(() => {
                        if (this.chart) this.chart.render();
                    });
                }
            };
        }
        const btnReloadHistory = document.getElementById('btnReloadHistory');
        if (btnReloadHistory) {
            btnReloadHistory.onclick = () => {
                if (this.mode === 'REPLAY') return;
                const depth = parseInt(localStorage.getItem('nexus_reload_depth') || '100', 10);
                this._announcePhase2Complete = (depth === 0 || isNaN(depth) || depth > 100);
                this.hydrateFromBackend().then(() => {
                    if (this.chart) this.chart.render();
                    if (this.opsConsole) {
                        if (this._announcePhase2Complete) {
                            this.opsConsole.showToast('HYDRATION', `Loaded latest ${this.allWindows.length} windows; fetching remaining archive in background...`, 'info');
                        } else {
                            this.opsConsole.showToast('HYDRATION', `Reloaded ${this.allWindows.length} windows from backend storage.`, 'success');
                        }
                    }
                });
            };
        }

        // Telemetry Ledger Pagination Controls (Tab 3)
        const selLedgerPageSize = document.getElementById('selectLedgerPageSize');
        if (selLedgerPageSize) {
            const savedPageSize = localStorage.getItem('nexus_ledger_page_size');
            if (savedPageSize !== null) {
                selLedgerPageSize.value = savedPageSize;
                const parsed = parseInt(savedPageSize, 10);
                if (!isNaN(parsed)) this.ledgerPageSize = parsed;
            }
            selLedgerPageSize.onchange = () => {
                const parsed = parseInt(selLedgerPageSize.value, 10);
                this.ledgerPageSize = isNaN(parsed) ? 100 : parsed;
                localStorage.setItem('nexus_ledger_page_size', String(this.ledgerPageSize));
                this.ledgerOffset = 0;
                this.loadTelemetryPage(0);
            };
        }
        const btnLedgerFirst = document.getElementById('btnLedgerFirst');
        const btnLedgerNewer = document.getElementById('btnLedgerNewer');
        const inLedgerPageNum = document.getElementById('inputLedgerPageNum');
        const btnLedgerOlder = document.getElementById('btnLedgerOlder');
        const btnLedgerLast = document.getElementById('btnLedgerLast');
        const btnLedgerLatest = document.getElementById('btnLedgerLatest');

        if (btnLedgerFirst) {
            btnLedgerFirst.onclick = () => {
                if (this.ledgerPageSize === 0) return;
                this.ledgerOffset = 0;
                this.loadTelemetryPage(0);
            };
        }
        if (btnLedgerNewer) {
            btnLedgerNewer.onclick = () => {
                if (this.ledgerPageSize === 0) return;
                if (this.ledgerOffset <= 0) return;
                this.ledgerOffset = Math.max(0, this.ledgerOffset - this.ledgerPageSize);
                this.loadTelemetryPage(this.ledgerOffset);
            };
        }
        if (inLedgerPageNum) {
            const handlePageJump = () => {
                if (this.ledgerPageSize === 0) return;
                const total = this.getEffectiveLedgerTotal();
                const totalPages = total > 0 ? Math.max(1, Math.ceil(total / this.ledgerPageSize)) : 1;
                let page = parseInt(inLedgerPageNum.value, 10);
                if (isNaN(page)) page = 1;
                page = Math.max(1, Math.min(totalPages, page));
                inLedgerPageNum.value = page;
                this.ledgerOffset = (page - 1) * this.ledgerPageSize;
                this.loadTelemetryPage(this.ledgerOffset);
            };
            inLedgerPageNum.onchange = handlePageJump;
            inLedgerPageNum.onkeydown = (e) => {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    handlePageJump();
                }
            };
        }
        if (btnLedgerOlder) {
            btnLedgerOlder.onclick = () => {
                if (this.ledgerPageSize === 0) return;
                const total = this.getEffectiveLedgerTotal();
                const lastOffset = total > 0 ? Math.floor((total - 1) / this.ledgerPageSize) * this.ledgerPageSize : 0;
                if (this.ledgerOffset >= lastOffset) return;
                this.ledgerOffset = Math.min(lastOffset, this.ledgerOffset + this.ledgerPageSize);
                this.loadTelemetryPage(this.ledgerOffset);
            };
        }
        if (btnLedgerLast) {
            btnLedgerLast.onclick = () => {
                if (this.ledgerPageSize === 0) return;
                const total = this.getEffectiveLedgerTotal();
                const lastOffset = total > 0 ? Math.floor((total - 1) / this.ledgerPageSize) * this.ledgerPageSize : 0;
                this.ledgerOffset = lastOffset;
                this.loadTelemetryPage(lastOffset);
            };
        }
        if (btnLedgerLatest) {
            btnLedgerLatest.onclick = () => {
                this.ledgerOffset = 0;
                this.updateLedgerPaginationControls();
                this.hydrateFromBackend().then(() => {
                    this.updateLedgerPaginationControls();
                    if (this.chart) this.chart.render();
                });
            };
        }

        const telemetryScrollWrapper = document.querySelector('#telemetryTableContainer .table-scroll-wrapper');
        if (telemetryScrollWrapper) {
            let vscrollRafPending = false;
            telemetryScrollWrapper.addEventListener('scroll', () => {
                if (!this._vscrollRows || vscrollRafPending) return;
                vscrollRafPending = true;
                requestAnimationFrame(() => {
                    vscrollRafPending = false;
                    if (this._vscrollRows) {
                        this.renderVirtualTelemetryWindow();
                    }
                });
            }, { passive: true });
        }

        // Tab 3: Archive Range & Export Controls
        const btnPullRange = document.getElementById('btnPullRange');
        if (btnPullRange) {
            btnPullRange.onclick = async () => {
                const statusEl = document.getElementById('archiveRangeStatus');
                const tbody = document.getElementById('archiveRangeBody');
                const params = this.buildArchiveRangeQueryParams();

                if (!params) {
                    if (statusEl) {
                        statusEl.textContent = 'Please specify either Start/End Window # or Start/End Date/Time.';
                        statusEl.style.color = 'var(--text-danger, #ef4444)';
                    }
                    return;
                }

                params.set('format', 'json');
                if (statusEl) {
                    statusEl.textContent = 'Pulling range from SQLite...';
                    statusEl.style.color = 'var(--text-muted)';
                }
                btnPullRange.disabled = true;
                const controller = new AbortController();
                const timeoutId = setTimeout(() => controller.abort(), 8000);

                try {
                    const res = await fetch(`${this.getApiBase()}/api/telemetry/range?${params.toString()}`, { signal: controller.signal });
                    if (!res.ok) {
                        const errData = await res.json().catch(() => ({}));
                        throw new Error(errData.detail || `HTTP ${res.status}`);
                    }
                    const rows = await res.json();
                    if (tbody) {
                        tbody.innerHTML = '';
                        if (!Array.isArray(rows) || rows.length === 0) {
                            tbody.innerHTML = '<tr><td colspan="6" style="text-align: center; color: var(--text-muted); padding: 12px;">No windows found for specified range</td></tr>';
                        } else {
                            const html = rows.map(r => {
                                const winId = r.window_id ?? r.id ?? 0;
                                const dt = r.epoch_ms ? new Date(Number(r.epoch_ms)) : null;
                                const tsDisplay = (dt && !isNaN(dt.getTime()))
                                    ? `${dt.getFullYear()}-${String(dt.getMonth() + 1).padStart(2, '0')}-${String(dt.getDate()).padStart(2, '0')} ${String(dt.getHours()).padStart(2, '0')}:${String(dt.getMinutes()).padStart(2, '0')}:${String(dt.getSeconds()).padStart(2, '0')}`
                                    : '--';
                                const rawRssi = r.rssi ?? r.rssi_mean ?? r.rssi_avg;
                                const rssiDisplay = (rawRssi !== null && rawRssi !== undefined && rawRssi !== 0) ? `${Number(rawRssi).toFixed(1)} dBm` : '--';
                                const zVal = Number(r.z_deauth ?? r.z_score ?? 0);
                                const isAnomaly = zVal >= 3.5 || Boolean(r.flag_nexus) || Boolean(r.is_attack_labelled);
                                const zSign = zVal >= 0 ? '+' : '';
                                const deauthVal = r.deauth ?? r.deauth_count ?? 0;

                                let pillClass = 'pill-active';
                                let stateLabel = 'NORMAL';
                                if (r.is_attack_labelled) {
                                    pillClass = 'pill-high';
                                    stateLabel = 'ATTACK';
                                } else if (r.flag_nexus || isAnomaly) {
                                    pillClass = 'pill-high';
                                    stateLabel = 'ANOMALY';
                                }

                                return `<tr><td class="font-mono">#${String(winId).padStart(5, '0')}</td><td class="font-mono">${tsDisplay}</td><td class="font-mono">${rssiDisplay}</td><td class="font-mono ${isAnomaly ? 'text-rose font-bold' : ''}">${zSign}${zVal.toFixed(2)} &sigma;</td><td class="font-mono">${deauthVal} /win</td><td><span class="status-pill ${pillClass}">${stateLabel}</span></td></tr>`;
                            }).join('');
                            tbody.innerHTML = html;
                        }
                    }
                    if (statusEl) {
                        statusEl.textContent = `Loaded ${rows.length} windows from SQLite archive.`;
                        statusEl.style.color = 'var(--text-muted)';
                    }
                } catch (e) {
                    const errMsg = (e && e.name === 'AbortError') ? 'Request timed out after 8s' : e.message;
                    if (statusEl) {
                        statusEl.textContent = `Error: ${errMsg}`;
                        statusEl.style.color = 'var(--text-danger, #ef4444)';
                    }
                } finally {
                    clearTimeout(timeoutId);
                    btnPullRange.disabled = false;
                }
            };
        }

        const btnDownloadRangeCsv = document.getElementById('btnDownloadRangeCsv');
        if (btnDownloadRangeCsv) {
            btnDownloadRangeCsv.onclick = () => {
                const statusEl = document.getElementById('archiveRangeStatus');
                const params = this.buildArchiveRangeQueryParams();
                if (!params) {
                    if (statusEl) {
                        statusEl.textContent = 'Please specify range before downloading CSV.';
                        statusEl.style.color = 'var(--text-danger, #ef4444)';
                    }
                    return;
                }
                params.set('format', 'csv');
                const downloadUrl = `${this.getApiBase()}/api/telemetry/range?${params.toString()}`;
                const link = document.createElement('a');
                link.href = downloadUrl;
                link.setAttribute('download', `nexus_archive_replay_${params.get('mode') || 'data'}.csv`);
                document.body.appendChild(link);
                link.click();
                document.body.removeChild(link);
                if (statusEl) {
                    statusEl.textContent = 'CSV download initiated.';
                    statusEl.style.color = 'var(--text-muted)';
                }
            };
        }

        // Initialize in clean non-Lab mode and restore persisted mode
        this.applyLabModeVisibility();
        const savedMode = localStorage.getItem('nexus_active_mode') || 'SIMULATION';
        this.setMode(savedMode, true);

        // Startup hydration from backend SQLite before starting live simulation ticks
        const hydratePromise = this.mode !== 'REPLAY'
            ? this.hydrateFromBackend().then(() => {
                if (this.chart) this.chart.render();
                if (savedMode === 'SIMULATION') {
                    this.startSimulation();
                }
            })
            : Promise.resolve();

        if (savedMode === 'LIVE' && this.serialReceiver) {
            this.serialReceiver.autoConnect(115200).then(async connected => {
                if (connected) {
                    await hydratePromise;
                    this.updateOperationalKpis();
                    this.updateNodeStatusDisplay();
                    this.updateNodeHealthCard();
                    if (this.opsConsole) {
                        this.opsConsole.showToast('SERIAL LINK', 'Reconnected to authorized ESP32 hardware node at 115200 baud.', 'success');
                    }
                    if (this.serialReceiver.sendSerialCommand) {
                        await new Promise(resolve => setTimeout(resolve, 150));
                        const lastKnownLiveWin = this.getLastContiguousLiveWin();
                        if (lastKnownLiveWin === 0) {
                            await this.serialReceiver.sendSerialCommand({ cmd: 'win_reset' });
                        } else {
                            this._sdSyncAddedCount = 0;
                            await this.serialReceiver.sendSerialCommand({ cmd: 'sd_sync', since_win: lastKnownLiveWin });
                        }
                    }
                }
            });
        }
    }

    initMitreCardDrilldown() {
        const mitreCards = [
            { id: 'cardMitreDeauth', tech: 'T1498.001', selector: '[data-tech="T1498"], [data-tech="T1498.001"]' },
            { id: 'cardMitreMgmt', tech: 'T1499', selector: '[data-tech="T1499"]' },
            { id: 'cardMitreRogue', tech: 'T1584', selector: '[data-tech="T1584"]' },
            { id: 'cardMitreBle', tech: 'T1557.001', selector: '[data-tech="T1557.001"]' }
        ];

        mitreCards.forEach(({ id, tech, selector }) => {
            const cardEl = document.getElementById(id) || document.querySelector(selector);
            if (cardEl) {
                cardEl.onclick = (e) => {
                    e.stopPropagation();
                    const isAlreadyActive = cardEl.classList.contains('active');
                    document.querySelectorAll('.mitre-tile').forEach(t => t.classList.remove('active'));

                    if (!isAlreadyActive) {
                        cardEl.classList.add('active');
                        // Switch active property tab to Tab 2 (incidents)
                        this.switchTab('incidents');
                        // Filter the incident table by that attack vector's MITRE code
                        if (this.incidentManager) {
                            this.incidentManager.setMitreFilter(tech);
                        }
                        // Display toast
                        if (this.opsConsole) {
                            this.opsConsole.showToast('FILTER APPLIED', `Showing incidents mapped to ${tech}.`, 'info');
                        }
                    } else {
                        if (this.incidentManager) {
                            this.incidentManager.setMitreFilter(null);
                        }
                        if (this.opsConsole) {
                            this.opsConsole.showToast('FILTER CLEARED', 'Showing all incidents.', 'info');
                        }
                    }
                };
            }
        });
    }

    initSettings() {
        const inAlpha = document.getElementById('inputAlpha');
        if (inAlpha) inAlpha.onchange = (e) => { this.alpha = parseFloat(e.target.value) || 0.9; };
        const inZ = document.getElementById('inputZScore');
        if (inZ) inZ.onchange = (e) => { this.zThreshold = parseFloat(e.target.value) || 3.5; };
        const inFixed = document.getElementById('inputFixedThreshold');
        if (inFixed) inFixed.onchange = (e) => { this.fixedThreshold = parseInt(e.target.value, 10) || 5; };
        const inWarmup = document.getElementById('inputWarmup');
        if (inWarmup) inWarmup.onchange = (e) => { this.warmupWindows = parseInt(e.target.value, 10) || 30; };

        const btnSaveSettings = document.getElementById('btnSaveSettings');
        if (btnSaveSettings) {
            btnSaveSettings.onclick = () => this.saveSettings();
        }

        const btnTestLlm = document.getElementById('btnTestLlmConnection');
        if (btnTestLlm) {
            btnTestLlm.onclick = () => this.testLlmEndpoint();
        }

        if (window.SettingsManager) {
            this.settingsManager = new SettingsManager();
            this.settingsManager.init();
        }
        if (window.EvaluationManager) {
            this.evaluationManager = new EvaluationManager();
            this.evaluationManager.init();
        }

        if (!this.settingsManager) {
            this.loadSettings();
        }
    }

    showWin32Dialog(title, contentHtml) {
        const modal = document.getElementById('win32Modal');
        const titleEl = document.getElementById('win32ModalTitle');
        const bodyEl = document.getElementById('win32ModalBody');
        const btnClose = document.getElementById('btnWin32ModalClose');
        const btnOk = document.getElementById('btnWin32ModalOk');
        if (!modal || !titleEl || !bodyEl) return;

        titleEl.textContent = title;
        bodyEl.innerHTML = contentHtml;
        modal.style.display = 'flex';

        const closeModal = () => { modal.style.display = 'none'; };
        if (btnClose) btnClose.onclick = closeModal;
        if (btnOk) btnOk.onclick = closeModal;
    }

    async triggerFileDownload(url) {
        if (!url) return;
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 8000);
        try {
            const resp = await fetch(url, { signal: controller.signal });
            if (!resp.ok) {
                throw new Error(`HTTP ${resp.status}`);
            }
            const blob = await resp.blob();
            const disp = resp.headers.get('Content-Disposition') || '';
            const match = disp.match(/filename="?([^";\n]+)"?/i);
            const filename = (match && match[1]) ? match[1].trim() : `nexus_export_${Date.now()}`;
            const objUrl = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = objUrl;
            a.setAttribute('download', filename);
            a.style.display = 'none';
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(objUrl), 1000);
        } catch (err) {
            if (this.opsConsole) {
                const msg = (err && err.name === 'AbortError')
                    ? 'Export request timed out after 8s.'
                    : `Export failed: ${err.message}`;
                this.opsConsole.showToast('EXPORT ERROR', msg, 'danger');
            }
        } finally {
            clearTimeout(timeoutId);
        }
    }

    getActiveExportUrls() {
        let startEpoch = null;
        let endEpoch = null;

        if (this.opsConsole && this.opsConsole.activeTimeRange === 'custom') {
            const startWinId = this.opsConsole.customRangeStart;
            const endWinId = this.opsConsole.customRangeEnd;
            if (startWinId !== null && endWinId !== null && this.allWindows.length > 0) {
                const wStart = this.allWindows.find(w => w.window_id === startWinId);
                const wEnd = this.allWindows.find(w => w.window_id === endWinId);
                if (wStart && wStart.epoch_ms) startEpoch = wStart.epoch_ms;
                if (wEnd && wEnd.epoch_ms) endEpoch = wEnd.epoch_ms;
            }
        } else if (this.opsConsole && ['15m', '1h', '24h'].includes(this.opsConsole.activeTimeRange)) {
            const range = this.opsConsole.activeTimeRange;
            const now = Date.now();
            if (range === '15m') startEpoch = now - 15 * 60 * 1000;
            else if (range === '1h') startEpoch = now - 60 * 60 * 1000;
            else if (range === '24h') startEpoch = now - 24 * 60 * 60 * 1000;
            endEpoch = now;
        }

        let queryParams = '';
        if (startEpoch !== null && endEpoch !== null) {
            queryParams = `&start_epoch_ms=${startEpoch}&end_epoch_ms=${endEpoch}`;
        }

        const modeParam = this.mode === 'SIMULATION' ? 'simulation' : 'live';
        return {
            jsonUrl: `/api/export/events?format=json&mode=${modeParam}${queryParams}`,
            csvUrl: `/api/export/telemetry?format=csv&mode=${modeParam}${queryParams}`
        };
    }

    triggerExportCsv() {
        if (this.mode === 'REPLAY') {
            this.exportCsv();
            return;
        }
        this.triggerFileDownload(this.getActiveExportUrls().csvUrl);
    }

    triggerExportJson() {
        if (this.mode === 'REPLAY') {
            this.exportJson();
            return;
        }
        this.triggerFileDownload(this.getActiveExportUrls().jsonUrl);
    }

    setGlobalAudioState(enabled) {
        setGlobalAudioState(enabled);
    }

    setAudioRadarState(enabled) {
        setGlobalAudioState(enabled);
    }

    toggleAudioRadar() {
        const current = window.audioRadar ? window.audioRadar.enabled : false;
        const newState = !current;
        setGlobalAudioState(newState);
        if (this.opsConsole) {
            this.opsConsole.showToast('AUDIO RADAR', `Threat Chirp Synthesizer: ${newState ? 'ACTIVE' : 'MUTED'}`, 'info');
        }
        return newState;
    }

    saveSettings() {
        if (this.settingsManager) {
            this.settingsManager.saveSettings();
            return;
        }
        const inMaxWindows = document.getElementById('inputMaxWindows');
        const inPruneDays = document.getElementById('inputPruneDays');
        const inLlmUrl = document.getElementById('inputLlmUrl');
        const inLlmModel = document.getElementById('inputLlmModel');
        const inAlpha = document.getElementById('inputAlpha');
        const inZ = document.getElementById('inputZScore');
        const inFixed = document.getElementById('inputFixedThreshold');
        const inWarmup = document.getElementById('inputWarmup');

        const maxWindows = inMaxWindows ? inMaxWindows.value : '500';
        const pruneDays = inPruneDays ? inPruneDays.value : '7';
        const alpha = inAlpha ? parseFloat(inAlpha.value) || 0.9 : 0.9;
        const zScore = inZ ? parseFloat(inZ.value) || 3.5 : 3.5;
        const fixedThreshold = inFixed ? parseInt(inFixed.value, 10) || 5 : 5;
        const warmup = inWarmup ? parseInt(inWarmup.value, 10) || 30 : 30;

        const prevPruneDays = localStorage.getItem('nexus_prune_days');

        try {
            localStorage.removeItem('nexus_api_key');
            if (inMaxWindows) localStorage.setItem('nexus_max_windows', maxWindows);
            if (inPruneDays) localStorage.setItem('nexus_prune_days', pruneDays);

            const settings = {
                maxWindows: parseInt(maxWindows, 10) || 500,
                pruneDays: parseInt(pruneDays, 10) || 7,
                llmUrl: inLlmUrl ? inLlmUrl.value.trim() : 'http://localhost:11434',
                llmModel: inLlmModel ? inLlmModel.value.trim() : 'llama3.2',
                alpha,
                zScore,
                fixedThreshold,
                warmup
            };
            localStorage.setItem('nexus_settings', JSON.stringify(settings));

            // Dual-profile storage: save to active mode's profile key
            const activeMode = localStorage.getItem('nexus_active_mode') || 'SIMULATION';
            const profileKey = activeMode === 'LIVE' ? 'nexus_settings_live' : 'nexus_settings_sim';
            localStorage.setItem(profileKey, JSON.stringify(settings));
        } catch (e) {
            // Standalone client state retained
        }

        // Send POST /api/settings with updated parameters
        fetch('/api/settings', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                alpha: alpha,
                z_threshold: zScore,
                warmup_windows: warmup,
                fixed_threshold: fixedThreshold
            })
        }).catch(() => {});

        // If prune days changed, trigger prune endpoint
        if (prevPruneDays !== null && prevPruneDays !== pruneDays) {
            const retentionHours = (parseInt(pruneDays, 10) || 7) * 24;
            fetch('/api/telemetry/prune', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Nexus-Key': 'nexus-local-dev-token'
                },
                body: JSON.stringify({ retention_hours: retentionHours })
            }).catch(() => {});
        }

        if (this.opsConsole) {
            this.opsConsole.showToast('SETTINGS SAVED', 'Local Ollama endpoint, model parameters, and retention policies updated.', 'success', 4000);
        }
    }

    loadSettings() {
        if (this.settingsManager) {
            this.settingsManager.loadSettings();
            return;
        }
        // Dynamic Database Pragmas query
        fetch('/api/database/status')
            .then(res => res.ok ? res.json() : null)
            .then(data => {
                if (data) {
                    const inJournal = document.getElementById('inputSqliteJournal');
                    const inSync = document.getElementById('inputSqliteSync');
                    if (inJournal && data.journal_mode) inJournal.value = data.journal_mode.toUpperCase();
                    if (inSync && data.synchronous !== undefined) inSync.value = data.synchronous;
                }
            })
            .catch(() => {});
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
                if (s.alpha !== undefined && inAlpha) {
                    inAlpha.value = s.alpha;
                    this.alpha = parseFloat(s.alpha);
                }
                if (s.zScore !== undefined && inZ) {
                    inZ.value = s.zScore;
                    this.zThreshold = parseFloat(s.zScore);
                }
                if (s.fixedThreshold !== undefined && inFixed) {
                    inFixed.value = s.fixedThreshold;
                    this.fixedThreshold = parseInt(s.fixedThreshold, 10);
                }
                if (s.warmup !== undefined && inWarmup) {
                    inWarmup.value = s.warmup;
                    this.warmupWindows = parseInt(s.warmup, 10);
                }
            }
        } catch (e) {
            // Standalone fallback
        }
    }

    async testLlmEndpoint() {
        if (this.settingsManager) {
            this.settingsManager.testLlmEndpoint();
            return;
        }
        const btn = document.getElementById('btnTestLlmConnection');
        const inUrl = document.getElementById('inputLlmUrl');
        const inModel = document.getElementById('inputLlmModel');
        const inKey = document.getElementById('inputApiKey');

        const endpointUrl = inUrl ? inUrl.value.trim() : 'http://localhost:11434';
        const model = inModel ? inModel.value.trim() : 'llama3.2';
        const apiKey = inKey ? inKey.value.trim() : '';

        const originalText = btn ? btn.textContent : 'Test Endpoint Connection';
        if (btn) {
            btn.textContent = 'Pinging endpoint...';
            btn.disabled = true;
        }

        try {
            const resp = await fetch('/api/assistant/test-endpoint', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    endpoint_url: endpointUrl,
                    model: model,
                    api_key: apiKey
                })
            });

            const data = await resp.json();
            if (data.status === 'online') {
                const toastMsg = `Ollama Online (${data.latency_ms}ms) | Model '${model}' ${data.model_found ? 'Ready' : 'Not Loaded'}`;
                if (this.opsConsole) {
                    this.opsConsole.showToast('ENDPOINT ONLINE', toastMsg, 'success');
                }
                if (btn) {
                    btn.textContent = `ONLINE (${data.latency_ms}ms)`;
                    btn.style.color = '#22c55e';
                    btn.style.borderColor = '#22c55e';
                }
            } else {
                const errorMsg = `AI Offline (Rule-Based Fallback Active): ${data.error || 'Connection refused'}`;
                if (this.opsConsole) {
                    this.opsConsole.showToast('AI OFFLINE', errorMsg, 'error');
                }
                if (btn) {
                    btn.textContent = 'AI Offline (Rule-Based Fallback Active)';
                    btn.style.color = '#ef4444';
                    btn.style.borderColor = '#ef4444';
                }
            }
        } catch (err) {
            const errorMsg = `AI Offline (Rule-Based Fallback Active): ${err.message || 'Connection refused'}`;
            if (this.opsConsole) {
                this.opsConsole.showToast('AI OFFLINE', errorMsg, 'error');
            }
            if (btn) {
                btn.textContent = 'AI Offline (Rule-Based Fallback Active)';
                btn.style.color = '#ef4444';
                btn.style.borderColor = '#ef4444';
            }
        } finally {
            setTimeout(() => {
                if (btn) {
                    btn.textContent = originalText;
                    btn.disabled = false;
                    btn.style.color = '';
                    btn.style.borderColor = '';
                }
            }, 3000);
        }
    }

    toggleLabMode() {
        this.labMode = !this.labMode;
        const btn = document.getElementById('btnToggleLabMode');
        if (btn) {
            if (this.labMode) {
                btn.classList.add('active');
                btn.innerHTML = `<span class="lab-mode-dot"></span><span>Lab Mode: ON</span>`;
            } else {
                btn.classList.remove('active');
                btn.innerHTML = `<span class="lab-mode-dot"></span><span>Lab Mode: OFF</span>`;
            }
        }
        this.applyLabModeVisibility();
    }

    applyLabModeVisibility() {
        const labControls = document.querySelectorAll('.lab-only-control');
        const showLabControls = Boolean(this.labMode && this.mode === 'SIMULATION');
        labControls.forEach(el => {
            el.style.display = showLabControls ? '' : 'none';
        });
        const syn = document.getElementById('syntheticActions');
        if (syn) syn.style.display = showLabControls ? 'flex' : 'none';
    }

    loadModeSettings(mode) {
        const profileKey = mode === 'LIVE' ? 'nexus_settings_live' : 'nexus_settings_sim';
        try {
            const raw = localStorage.getItem(profileKey);
            if (!raw) return;
            const s = JSON.parse(raw);
            const inAlpha = document.getElementById('inputAlpha');
            const inZ = document.getElementById('inputZScore');
            const inFixed = document.getElementById('inputFixedThreshold');
            const inWarmup = document.getElementById('inputWarmup');
            const inLlmUrl = document.getElementById('inputLlmUrl');
            const inLlmModel = document.getElementById('inputLlmModel');

            if (s.alpha !== undefined && inAlpha) { inAlpha.value = s.alpha; this.alpha = parseFloat(s.alpha) || 0.9; }
            if (s.zScore !== undefined && inZ) { inZ.value = s.zScore; this.zThreshold = parseFloat(s.zScore) || 3.5; }
            if (s.fixedThreshold !== undefined && inFixed) { inFixed.value = s.fixedThreshold; this.fixedThreshold = parseInt(s.fixedThreshold, 10) || 5; }
            if (s.warmup !== undefined && inWarmup) { inWarmup.value = s.warmup; this.warmupWindows = parseInt(s.warmup, 10) || 30; }
            if (s.llmUrl && inLlmUrl) inLlmUrl.value = s.llmUrl;
            if (s.llmModel && inLlmModel) inLlmModel.value = s.llmModel;
        } catch (e) {
            // Profile not yet stored; keep current values
        }
    }

    getDominantZScore(zList) {
        let best = 0;
        for (const raw of zList) {
            const val = Number(raw);
            if (Number.isFinite(val) && Math.abs(val) > Math.abs(best)) {
                best = val;
            }
        }
        return best;
    }

    getEffectiveLedgerTotal() {
        if (this.allWindows.length > 0) {
            return this.allWindows.length;
        }
        return this.ledgerTotalCount || 0;
    }

    updateLedgerPaginationControls() {
        const total = this.getEffectiveLedgerTotal();
        const totalPages = (this.ledgerPageSize === 0 || total === 0) ? 1 : Math.max(1, Math.ceil(total / this.ledgerPageSize));
        const currentPage = (this.ledgerPageSize === 0) ? 1 : Math.min(totalPages, Math.floor(this.ledgerOffset / this.ledgerPageSize) + 1);

        const inPageNum = document.getElementById('inputLedgerPageNum');
        const elTotalPages = document.getElementById('ledgerTotalPages');
        const btnFirst = document.getElementById('btnLedgerFirst');
        const btnNewer = document.getElementById('btnLedgerNewer');
        const btnOlder = document.getElementById('btnLedgerOlder');
        const btnLast = document.getElementById('btnLedgerLast');

        if (inPageNum) {
            inPageNum.value = currentPage;
            inPageNum.max = totalPages;
            inPageNum.disabled = (this.ledgerPageSize === 0);
        }
        if (elTotalPages) {
            elTotalPages.textContent = totalPages;
        }

        const isAll = (this.ledgerPageSize === 0);
        if (btnFirst) btnFirst.disabled = isAll || currentPage <= 1;
        if (btnNewer) btnNewer.disabled = isAll || currentPage <= 1;
        if (btnOlder) btnOlder.disabled = isAll || currentPage >= totalPages;
        if (btnLast) btnLast.disabled = isAll || currentPage >= totalPages;
    }

    buildTelemetryRowHtml(row, hiddenAttr = '') {
        const zVal = Number(row.z_score ?? 0);
        const isAnomaly = zVal >= 3.5 || row.state.includes('ANOMALY');
        const zSign = zVal >= 0 ? '+' : '';
        const rssiDisplay = (row.rssi === null || row.rssi === undefined || row.rssi === 0) ? '--' : `${row.rssi} dBm`;
        let pillClass = 'pill-active';
        if (row.state.includes('WARMUP')) pillClass = 'pill-warmup';
        else if (isAnomaly) pillClass = 'pill-high';

        return `<tr data-window-id="${row.window_id}"${hiddenAttr}><td class="font-mono">#${String(row.window_id).padStart(5, '0')}</td><td class="font-mono">${rssiDisplay}</td><td class="font-mono ${isAnomaly ? 'text-rose font-bold' : ''}">${zSign}${zVal.toFixed(2)} &sigma;</td><td class="font-mono">${row.deauth_rate} /win</td><td><span class="status-pill ${pillClass}">${row.state}</span></td></tr>`;
    }

    renderVirtualTelemetryWindow() {
        if (!this._vscrollRows || !this.tableManager || !this.tableManager.telemetryTbody) return;
        const tbody = this.tableManager.telemetryTbody;
        const wrapper = document.querySelector('#telemetryTableContainer .table-scroll-wrapper');
        const rows = this._vscrollRows;
        const rowH = this._vscrollRowHeight || 22;
        const scrollTop = wrapper ? wrapper.scrollTop : 0;
        const clientHeight = (wrapper && wrapper.clientHeight > 0) ? wrapper.clientHeight : 450;

        const startIdx = Math.max(0, Math.floor(scrollTop / rowH) - 10);
        const endIdx = Math.min(rows.length, Math.ceil((scrollTop + clientHeight) / rowH) + 15);

        const parts = [];
        if (startIdx > 0) {
            parts.push(`<tr class="vscroll-spacer"><td colspan="5" style="height:${startIdx * rowH}px;padding:0;border:none;"></td></tr>`);
        }
        for (let i = startIdx; i < endIdx; i++) {
            parts.push(this.buildTelemetryRowHtml(rows[i]));
        }
        if (endIdx < rows.length) {
            parts.push(`<tr class="vscroll-spacer"><td colspan="5" style="height:${(rows.length - endIdx) * rowH}px;padding:0;border:none;"></td></tr>`);
        }
        tbody.innerHTML = parts.join('');
    }

    renderTelemetryRowsBatch(rowsNewestFirst, onComplete = null) {
        if (!this.tableManager || !this.tableManager.telemetryTbody) return;
        const renderToken = (this._ledgerRenderToken = (this._ledgerRenderToken || 0) + 1);
        const total = rowsNewestFirst.length;
        this.tableManager.maxTelemetryRows = Math.max(500, total);
        const tbody = this.tableManager.telemetryTbody;

        if (total === 0) {
            this._vscrollRows = null;
            tbody.innerHTML = '';
            if (typeof onComplete === 'function') onComplete();
            return;
        }

        const hasFilter = (this.tableManager.windowFilterStart !== null && this.tableManager.windowFilterEnd !== null);
        if (this.ledgerPageSize === 0 && total > 150 && !hasFilter) {
            this._vscrollRows = rowsNewestFirst;
            this.renderVirtualTelemetryWindow();
            const firstDataRow = tbody.querySelector('tr:not(.vscroll-spacer)');
            if (firstDataRow) {
                const measuredH = firstDataRow.getBoundingClientRect().height;
                if (measuredH > 0) {
                    this._vscrollRowHeight = measuredH;
                }
            }
            if (typeof onComplete === 'function') onComplete();
            return;
        }

        this._vscrollRows = null;
        tbody.innerHTML = '';

        const filterStart = this.tableManager.windowFilterStart;
        const filterEnd = this.tableManager.windowFilterEnd;
        const pageInfo = document.getElementById('ledgerPageInfo');
        const chunkSize = 250;

        const buildChunkHtml = (startIdx, endIdx) => {
            const parts = new Array(endIdx - startIdx);
            for (let i = startIdx; i < endIdx; i++) {
                const row = rowsNewestFirst[i];
                const hiddenAttr = (hasFilter && (row.window_id < filterStart || row.window_id > filterEnd))
                    ? ' style="display: none;"'
                    : '';
                parts[i - startIdx] = this.buildTelemetryRowHtml(row, hiddenAttr);
            }
            return parts.join('');
        };

        const firstEnd = Math.min(chunkSize, total);
        tbody.insertAdjacentHTML('beforeend', buildChunkHtml(0, firstEnd));

        if (firstEnd >= total) {
            if (typeof onComplete === 'function') onComplete();
            return;
        }

        if (pageInfo) {
            pageInfo.textContent = `Rendering ${firstEnd}/${total} windows...`;
        }

        let cursor = firstEnd;
        const stepChunk = () => {
            if (this._ledgerRenderToken !== renderToken) return;
            const nextEnd = Math.min(cursor + chunkSize, total);
            tbody.insertAdjacentHTML('beforeend', buildChunkHtml(cursor, nextEnd));
            cursor = nextEnd;

            if (cursor < total) {
                if (pageInfo) {
                    pageInfo.textContent = `Rendering ${cursor}/${total} windows...`;
                }
                requestAnimationFrame(stepChunk);
            } else if (typeof onComplete === 'function') {
                onComplete();
            }
        };
        requestAnimationFrame(stepChunk);
    }

    renderTelemetryPage(offset = 0) {
        if (!this.tableManager || !this.tableManager.telemetryTbody) return false;
        const total = this.allWindows.length;
        const pageInfo = document.getElementById('ledgerPageInfo');
        if (total === 0) {
            this.tableManager.telemetryTbody.innerHTML = '';
            if (pageInfo) pageInfo.textContent = 'No windows loaded';
            this.updateLedgerPaginationControls();
            return false;
        }

        const pageSize = this.ledgerPageSize;
        if (pageSize > 0 && offset >= total) {
            offset = Math.max(0, Math.floor((total - 1) / pageSize) * pageSize);
            this.ledgerOffset = offset;
        }
        const endIdx = pageSize === 0 ? total : Math.max(0, total - offset);
        const startIdx = pageSize === 0 ? 0 : Math.max(0, endIdx - pageSize);
        if (startIdx >= endIdx) return false;

        const rowsNewestFirst = [];
        for (let idx = endIdx - 1; idx >= startIdx; idx--) {
            const w = this.allWindows[idx];
            const winId = w.window_id ?? 0;
            const payload = w.payload || {};
            const deauth = payload.deauth ?? 0;
            const rssi = payload.rssi ?? null;
            const dominantZ = w.dominant_z ?? 0;
            let winState = winId >= this.warmupWindows ? 'ACTIVE' : `WARMUP [${winId}/${this.warmupWindows}]`;
            if (w.flag_nexus) winState = 'ANOMALY';
            rowsNewestFirst.push({
                window_id: winId,
                rssi: rssi,
                z_score: dominantZ,
                deauth_rate: deauth,
                state: winState
            });
        }

        const latestId = String(this.allWindows[total - 1].window_id ?? 0).padStart(5, '0');
        const updatePageInfo = () => {
            if (pageInfo) {
                if (pageSize === 0 || rowsNewestFirst.length === total) {
                    pageInfo.textContent = `Showing all ${total} windows (Latest #${latestId})`;
                } else {
                    const startRow = offset + 1;
                    const endRow = offset + rowsNewestFirst.length;
                    pageInfo.textContent = `Showing rows ${startRow}–${endRow} of ${total} (Latest #${latestId})`;
                }
            }
            this.updateLedgerPaginationControls();
        };

        this.renderTelemetryRowsBatch(rowsNewestFirst, updatePageInfo);
        this.updateLedgerPaginationControls();
        return true;
    }

    async loadTelemetryPage(offset = 0) {
        if (!this.tableManager || !this.tableManager.telemetryTbody) return;
        const pageToken = (this._ledgerPageToken = (this._ledgerPageToken || 0) + 1);
        if (this._ledgerPageAbortController) {
            this._ledgerPageAbortController.abort();
            this._ledgerPageAbortController = null;
        }

        const pageSize = this.ledgerPageSize;
        const totalInMem = this.allWindows.length;
        const canServeFromMemory = totalInMem > 0 && (
            (pageSize === 0 && (this.allWindowsHydratedAll || offset === 0)) ||
            (pageSize > 0 && offset < totalInMem && ((totalInMem - offset) >= pageSize || this.allWindowsHydratedAll))
        );
        if (canServeFromMemory && this.renderTelemetryPage(offset)) {
            return;
        }

        const apiBase = window.location.port === '8000' ? '' : 'http://127.0.0.1:8000';
        const modeParam = (this.mode || 'SIMULATION').toLowerCase();
        const pageInfo = document.getElementById('ledgerPageInfo');
        this._ledgerPageAbortController = new AbortController();

        const fallbackToLastLoadedPage = () => {
            if (this.allWindows.length > 0 && pageSize > 0) {
                const clampedOffset = Math.max(0, Math.floor((Math.max(this.allWindows.length, 1) - 1) / pageSize) * pageSize);
                this.ledgerOffset = clampedOffset;
                this.renderTelemetryPage(clampedOffset);
            }
        };

        try {
            const res = await fetch(
                `${apiBase}/api/telemetry/recent?mode=${modeParam}&limit=${pageSize}&offset=${offset}&compact=1`,
                { signal: this._ledgerPageAbortController.signal }
            );
            if (this._ledgerPageToken !== pageToken) return;
            if (!res.ok) {
                fallbackToLastLoadedPage();
                return;
            }

            const totalHeader = res.headers.get('X-Total-Count');
            const totalHdr = parseInt(totalHeader || '0', 10);
            if (Number.isFinite(totalHdr) && totalHdr > 0) this.ledgerTotalCount = totalHdr;
            const windows = await res.json();
            if (this._ledgerPageToken !== pageToken) return;
            if (!Array.isArray(windows) || windows.length === 0) {
                if (this.allWindows.length > 0 && pageSize > 0) {
                    fallbackToLastLoadedPage();
                } else {
                    if (offset > 0 && pageSize > 0) {
                        this.ledgerOffset = Math.max(0, offset - pageSize);
                    }
                    if (pageInfo) pageInfo.textContent = 'End of SQLite archive reached';
                }
                return;
            }

            // Sort descending so newest is at the top of the table
            windows.sort((a, b) => (b.window_id ?? b.id ?? 0) - (a.window_id ?? a.id ?? 0));

            const rowsNewestFirst = windows.map(w => {
                const winId = w.window_id ?? w.id ?? 0;
                const deauth = w.deauth_count ?? w.deauth ?? 0;
                const rawRssi = w.rssi_avg ?? w.rssi;
                const isSimRow = (w.data_source ? String(w.data_source).toLowerCase() === 'simulation' : this.mode === 'SIMULATION');
                const rssi = (rawRssi !== undefined && rawRssi !== null && rawRssi !== 0) ? rawRssi : (isSimRow ? -68 : null);
                const dominantZ = this.getDominantZScore([w.z_deauth, w.z_mgmt, w.z_ble, w.z_rogue]);
                let winState = winId >= this.warmupWindows ? 'ACTIVE' : `WARMUP [${winId}/${this.warmupWindows}]`;
                if (w.flag_nexus) winState = 'ANOMALY';
                return {
                    window_id: winId,
                    rssi: rssi,
                    z_score: dominantZ,
                    deauth_rate: deauth,
                    state: winState
                };
            });

            const maxId = String(windows[0].window_id ?? windows[0].id ?? 0).padStart(5, '0');
            const minId = String(windows[windows.length - 1].window_id ?? windows[windows.length - 1].id ?? 0).padStart(5, '0');
            const totalSuffix = totalHeader ? ` of ${totalHeader}` : '';
            this.renderTelemetryRowsBatch(rowsNewestFirst, () => {
                if (pageInfo) {
                    pageInfo.textContent = pageSize === 0
                        ? `Showing all ${windows.length} windows (Latest #${maxId})`
                        : `Showing Windows #${minId} – #${maxId} (Offset ${offset}${totalSuffix})`;
                }
                this.updateLedgerPaginationControls();
            });
        } catch (e) {
            if (e && e.name === 'AbortError') return;
            fallbackToLastLoadedPage();
            if (pageInfo && this.allWindows.length === 0) pageInfo.textContent = 'Backend offline — unable to load archive page';
        } finally {
            if (this._ledgerPageToken === pageToken) {
                this._ledgerPageAbortController = null;
                this.updateLedgerPaginationControls();
            }
        }
    }

    normalizeHydratedWindow(w, mode) {
        const deauth = Number(w.deauth_count ?? w.deauth ?? 0);
        const mgmt   = Number(w.mgmt_count   ?? w.mgmt   ?? 0);
        const ble    = Number(w.ble_count    ?? w.ble    ?? 0);
        const rogue  = Number(w.rogue_count  ?? w.rogue  ?? 0);
        const nfc    = Number(w.nfc_count    ?? w.nfc    ?? 0);
        const rawRssi = w.rssi_avg ?? w.rssi;
        const isSimRow = (w.data_source ? String(w.data_source).toLowerCase() === 'simulation' : mode === 'SIMULATION');
        const rssi   = (rawRssi !== undefined && rawRssi !== null && rawRssi !== 0) ? rawRssi : (isSimRow ? -68 : null);
        const winId  = w.window_id     ?? w.id     ?? 0;

        const zDeauth = w.z_deauth ?? 0;
        const zMgmt   = w.z_mgmt   ?? 0;
        const zBle    = w.z_ble    ?? 0;
        const zRogue  = w.z_rogue  ?? 0;
        const dominantZ = this.getDominantZScore([zDeauth, zMgmt, zBle, zRogue]);

        return {
            window_id: winId,
            epoch_ms: w.epoch_ms || Date.now(),
            data_source: w.data_source || mode.toLowerCase(),
            payload: { deauth, mgmt, ble, rogue, nfc, rssi },
            z_scores: { deauth: zDeauth, mgmt: zMgmt, ble: zBle, rogue: zRogue },
            dominant_z: dominantZ,
            is_attack_labelled: w.is_attack_labelled || 0,
            flag_fixed: Boolean(w.flag_fixed),
            flag_adaptive: Boolean(w.flag_adaptive),
            flag_nexus: Boolean(w.flag_nexus)
        };
    }

    buildArchiveRangeQueryParams() {
        const startWinEl = document.getElementById('inputRangeStartWin');
        const endWinEl = document.getElementById('inputRangeEndWin');
        const startDtEl = document.getElementById('inputRangeStartDt');
        const endDtEl = document.getElementById('inputRangeEndDt');

        const startWin = startWinEl && startWinEl.value.trim() !== '' ? parseInt(startWinEl.value.trim(), 10) : null;
        const endWin = endWinEl && endWinEl.value.trim() !== '' ? parseInt(endWinEl.value.trim(), 10) : null;

        const activeMode = (localStorage.getItem('nexus_active_mode') || this.mode || 'simulation').toLowerCase();

        if (startWin !== null && !isNaN(startWin) && endWin !== null && !isNaN(endWin)) {
            const params = new URLSearchParams();
            params.set('mode', activeMode);
            params.set('start_win', String(Math.min(startWin, endWin)));
            params.set('end_win', String(Math.max(startWin, endWin)));
            return params;
        }

        const startDt = startDtEl && startDtEl.value ? new Date(startDtEl.value).getTime() : null;
        const endDt = endDtEl && endDtEl.value ? new Date(endDtEl.value).getTime() : null;

        if (startDt !== null && !isNaN(startDt) && endDt !== null && !isNaN(endDt)) {
            const params = new URLSearchParams();
            params.set('mode', activeMode);
            params.set('start_epoch_ms', String(Math.min(startDt, endDt)));
            params.set('end_epoch_ms', String(Math.max(startDt, endDt)));
            return params;
        }

        return null;
    }

    rebuildChartFromWindows(windows) {
        if (!this.chart || typeof this.chart.addMultiPoint !== 'function') return;
        this.chart.clear();
        const maxWinCap = parseInt(document.getElementById('inputMaxWindows')?.value || '500', 10) || 500;
        const chartCap = Math.min(windows.length, Math.min(maxWinCap, 500));
        const chartStartIdx = Math.max(0, windows.length - chartCap);

        for (let idx = chartStartIdx; idx < windows.length; idx++) {
            const w = windows[idx];
            const p = w.payload || {};
            const zs = w.z_scores || {};
            const zDeauth = Number(zs.deauth ?? 0);
            const zMgmt = Number(zs.mgmt ?? 0);
            const zBle = Number(zs.ble ?? 0);
            const zRogue = Number(zs.rogue ?? 0);
            const postWarmup = Number(w.window_id ?? 0) > this.warmupWindows;
            this.chart.addMultiPoint({
                window_id: w.window_id,
                is_attack_labelled: w.is_attack_labelled || 0,
                signals: {
                    deauth: { observed: p.deauth ?? 0, mean: p.deauth ?? 0, sd: 1.0, flagged: postWarmup && zDeauth > this.zThreshold, z: zDeauth },
                    mgmt:   { observed: p.mgmt ?? 0,   mean: p.mgmt ?? 0,   sd: 4.0, flagged: postWarmup && zMgmt > this.zThreshold,   z: zMgmt },
                    ble:    { observed: p.ble ?? 0,    mean: p.ble ?? 0,    sd: 4.0, flagged: postWarmup && zBle > this.zThreshold,    z: zBle },
                    rogue:  { observed: p.rogue ?? 0,  mean: 0,             sd: 0.5, flagged: postWarmup && (zRogue > this.zThreshold || (Boolean(w.flag_nexus) && (p.rogue ?? 0) > 0)), z: zRogue }
                }
            });
        }
        this.chart.render();
    }

    async runPhase2HistoryAppend(mode, depth, hydrateToken, signal = null) {
        if (depth > 0 && depth <= 100) return;
        this._phase2Loading = true;
        this.updateLedgerPaginationControls();
        try {
            const apiBase = this.getApiBase();
            const pageInfo = document.getElementById('ledgerPageInfo');
            const fetchLimit = (depth === 0 || isNaN(depth)) ? 0 : Math.max(0, depth - 100);
            const activeSignal = signal || (this._hydrateAbortController ? this._hydrateAbortController.signal : null);

            if (pageInfo) {
                pageInfo.textContent = `Loading older archive (${this.allWindows.length} loaded)...`;
            }

            let olderWindows = null;
            try {
                const fetchOpts = activeSignal ? { signal: activeSignal } : {};
                const res = await fetch(`${apiBase}/api/telemetry/recent?mode=${mode.toLowerCase()}&limit=${fetchLimit}&offset=100&compact=1`, fetchOpts);
                if (!res.ok) return;
                olderWindows = await res.json();
            } catch (e) {
                if (e && e.name === 'AbortError') return;
                return;
            }

            if (this._hydrateToken !== hydrateToken) return;

            if (Array.isArray(olderWindows) && olderWindows.length > 0) {
                const newRecords = olderWindows.map(w => this.normalizeHydratedWindow(w, mode));
                newRecords.sort((a, b) => a.window_id - b.window_id);

                const existingIds = new Set(this.allWindows.map(w => w.window_id));
                const uniqueOlder = newRecords.filter(w => !existingIds.has(w.window_id));

                if (uniqueOlder.length > 0) {
                    this.allWindows = uniqueOlder.concat(this.allWindows);
                }
            }

            const telemetryPanel = document.getElementById('panel-telemetry');
            const isTelemetryActive = Boolean(
                telemetryPanel && (telemetryPanel.classList.contains('active') || telemetryPanel.style.display === 'flex')
            );
            if (isTelemetryActive) {
                this.renderTelemetryPage(this.ledgerOffset);
            } else {
                this.telemetryTableDirty = true;
            }
            this.syncAnomalyAlertsLogFromWindows();

            if (this._announcePhase2Complete) {
                this._announcePhase2Complete = false;
                if (this.opsConsole) {
                    this.opsConsole.showToast('HYDRATION', `Reloaded ${this.allWindows.length} windows from backend storage.`, 'success');
                }
            }
        } finally {
            this._phase2Loading = false;
            this.updateLedgerPaginationControls();
        }
    }

    syncAnomalyAlertsLogFromWindows() {
        if (!this.tableManager || typeof this.tableManager.renderAlertsBatch !== 'function') return;
        const anomalyAlerts = [];
        for (let idx = this.allWindows.length - 1; idx >= 0; idx--) {
            const w = this.allWindows[idx];
            if (!w || !w.flag_nexus) continue;
            const p = w.payload || {};
            const deauth = p.deauth ?? 0;
            const mgmt = p.mgmt ?? 0;
            const ble = p.ble ?? 0;
            const rogue = p.rogue ?? 0;
            const z = Number(w.dominant_z ?? 0);
            const absZ = Math.abs(z);

            const type = rogue > 0
                ? 'Rogue AP / Evil Twin'
                : (deauth >= 5 ? 'Deauth Burst Anomaly' : 'Multi-Signal Statistical Anomaly');
            const severity = absZ >= 8 ? 'high' : (absZ >= 4.5 ? 'medium' : 'low');
            const confidence = Math.max(0.55, Math.min(0.99, 0.55 + (absZ / 20)));

            anomalyAlerts.push({
                id: `EV-${String(w.window_id).padStart(5, '0')}`,
                window: w.window_id,
                type,
                severity,
                confidence,
                deauth,
                mgmt,
                ble,
                rogue,
                z_score: z,
                explanation: `Hydrated anomaly at window #${w.window_id} (dominant Z=${z.toFixed(2)}\u03C3).`
            });
        }
        this.tableManager.renderAlertsBatch(anomalyAlerts);
    }

    async hydrateFromBackend(explicitMode = null) {
        const activeMode = (explicitMode || this.mode || localStorage.getItem('nexus_active_mode') || 'SIMULATION').toUpperCase();
        if (activeMode === 'REPLAY') return;
        const mode = activeMode;
        const depth = parseInt(localStorage.getItem('nexus_reload_depth') || '100', 10);
        const apiBase = this.getApiBase();
        this.ledgerOffset = 0;
        this.allWindowsHydratedAll = (depth === 0 || isNaN(depth));
        this._phase2Loading = (depth === 0 || isNaN(depth) || depth > 100);
        let phase2Launched = false;
        const pageInfo = document.getElementById('ledgerPageInfo');
        if (pageInfo) {
            pageInfo.textContent = `Loading ${depth === 0 || isNaN(depth) ? 'all stored' : depth} windows...`;
        }

        const wasRunning = (mode === 'SIMULATION' && Boolean(this.running));
        if (wasRunning && typeof this.stopSimulation === 'function') {
            this.stopSimulation();
        }

        this._hydrateToken = (this._hydrateToken || 0) + 1;
        const currentHydrateToken = this._hydrateToken;

        if (this._hydrateAbortController) {
            this._hydrateAbortController.abort();
        }
        this._hydrateAbortController = new AbortController();
        const signal = this._hydrateAbortController.signal;

        let resolveInitialHydrate = null;
        this._initialHydratePromise = new Promise(resolve => {
            resolveInitialHydrate = resolve;
        });

        try {
            // Phase 1 (Immediate Fast Boot): Fetch limit=100 (or depth if <100) in parallel with incidents
            const phase1Limit = (depth > 0 && depth < 100) ? depth : 100;
            const telPromise = fetch(`${apiBase}/api/telemetry/recent?mode=${mode.toLowerCase()}&limit=${phase1Limit}&compact=1`, { signal })
                .then(async (telRes) => {
                    if (!telRes.ok) return;
                    const totalHdr = parseInt(telRes.headers.get('X-Total-Count') || '0', 10);
                    if (Number.isFinite(totalHdr) && totalHdr > 0) this.ledgerTotalCount = totalHdr;
                    const windows = await telRes.json();
                    if (!Array.isArray(windows) || this._hydrateToken !== currentHydrateToken) return;

                    // Existing rows stay visible until Phase 1 data resolves!
                    this._ledgerRenderToken = (this._ledgerRenderToken || 0) + 1;
                    this.syntheticBurstRemaining = 0;
                    this.syntheticBurstType = null;
                    this.activeAttackLabelling = false;
                    this.allWindows = [];
                    if (this.chart) this.chart.clear();
                    if (this.tableManager && typeof this.tableManager.clear === 'function') {
                        this.tableManager.clear();
                    }

                    if (windows.length === 0) {
                        this.ledgerTotalCount = 0;
                        if (pageInfo) {
                            pageInfo.textContent = mode === 'LIVE' ? 'No live hardware windows recorded yet' : 'No windows recorded in storage';
                        }
                        this.telemetryTableDirty = false;
                        this.updateLedgerPaginationControls();
                        return;
                    }

                    windows.sort((a, b) => (a.window_id ?? a.id ?? 0) - (b.window_id ?? b.id ?? 0));
                    const maxWinCap = parseInt(document.getElementById('inputMaxWindows')?.value || '500', 10) || 500;
                    const chartCap = Math.min(windows.length, Math.min(maxWinCap, 500));
                    const chartStartIdx = Math.max(0, windows.length - chartCap);

                    for (let idx = 0; idx < windows.length; idx++) {
                        const w = windows[idx];
                        const windowRecord = this.normalizeHydratedWindow(w, mode);
                        this.allWindows.push(windowRecord);

                        if (idx >= chartStartIdx && this.chart && typeof this.chart.addMultiPoint === 'function') {
                            const p = windowRecord.payload || {};
                            const meanDeauth = w.ewma_deauth_mean ?? 0;
                            const zDeauth = Number(w.z_deauth ?? 0);
                            const zMgmt   = Number(w.z_mgmt   ?? 0);
                            const zBle    = Number(w.z_ble    ?? 0);
                            const zRogue  = Number(w.z_rogue  ?? 0);
                            const postWarmup = Number(windowRecord.window_id ?? 0) > this.warmupWindows;
                            this.chart.addMultiPoint({
                                window_id: windowRecord.window_id,
                                is_attack_labelled: 0,
                                signals: {
                                    deauth: { observed: p.deauth ?? 0, mean: meanDeauth, sd: 1.0, flagged: postWarmup && zDeauth > this.zThreshold, z: zDeauth },
                                    mgmt:   { observed: p.mgmt ?? 0,   mean: p.mgmt ?? 0, sd: 4.0, flagged: postWarmup && zMgmt > this.zThreshold,   z: zMgmt },
                                    ble:    { observed: p.ble ?? 0,    mean: p.ble ?? 0,  sd: 4.0, flagged: postWarmup && zBle > this.zThreshold,     z: zBle },
                                    rogue:  { observed: p.rogue ?? 0,  mean: 0,           sd: 0.5, flagged: postWarmup && (zRogue > this.zThreshold || (Boolean(windowRecord.flag_nexus) && (p.rogue ?? 0) > 0)), z: zRogue }
                                }
                            });
                        }
                    }

                    // Render chart immediately after telemetry resolves without waiting for secondary panels
                    requestAnimationFrame(() => {
                        if (this.chart) {
                            this.chart.resize();
                            this.chart.render();
                        }
                    });

                    const telemetryPanel = document.getElementById('panel-telemetry');
                    const isTelemetryActive = Boolean(
                        telemetryPanel && (telemetryPanel.classList.contains('active') || getComputedStyle(telemetryPanel).display !== 'none')
                    );
                    if (isTelemetryActive) {
                        this.telemetryTableDirty = false;
                        this.renderTelemetryPage(0);
                    } else {
                        this.telemetryTableDirty = true;
                    }
                    this.syncAnomalyAlertsLogFromWindows();

                    const maxLoadedWin = windows.reduce((maxId, w) => {
                        const wid = Number(w.window_id ?? w.id ?? 0);
                        return Number.isFinite(wid) && wid > maxId ? wid : maxId;
                    }, 0);
                    this.windowCount = Math.max(this.windowCount, maxLoadedWin);
                    this.isWarmup = this.windowCount < this.warmupWindows;
                    this.updateOperationalKpis();
                    this.updateNodeHealthCard();
                    if (this.opsConsole && typeof this.opsConsole.refreshViews === 'function') {
                        this.opsConsole.refreshViews();
                    }
                })
                .catch((err) => {
                    if (err && err.name === 'AbortError') return;
                })
                .finally(() => {
                    if (resolveInitialHydrate) {
                        resolveInitialHydrate();
                        resolveInitialHydrate = null;
                    }
                });

            const incPromise = fetch(`${apiBase}/api/incidents?mode=${mode.toLowerCase()}`, { signal })
                .then(async (incRes) => {
                    if (!incRes.ok) return;
                    const incData = await incRes.json();
                    const incList = Array.isArray(incData)
                        ? incData
                        : (Array.isArray(incData.active_incidents) ? incData.active_incidents : []);

                    if (this.incidentManager && incList.length > 0 && this._hydrateToken === currentHydrateToken) {
                        const normalizedIncidents = incList.map(inc => {
                            let remSteps = [0];
                            if (Array.isArray(inc.remediation_steps)) {
                                remSteps = inc.remediation_steps;
                            } else if (typeof inc.remediation_steps === 'string') {
                                try {
                                    remSteps = JSON.parse(inc.remediation_steps || '[0]');
                                } catch (e) {
                                    remSteps = [0];
                                }
                            }
                            const sevUpper = String(inc.severity || 'HIGH').toUpperCase();
                            const resolvedWin = inc.start_window ?? inc.window_id ?? '--';
                            return {
                                ...inc,
                                id: inc.incident_id || inc.id,
                                db_id: inc.id,
                                type: inc.type || inc.title || inc.event_type || inc.primary_type || 'Wireless Anomaly',
                                type_key: inc.type_key || inc.primary_type || 'deauth',
                                start_window: resolvedWin,
                                window_id: inc.window_id ?? inc.start_window ?? '--',
                                time: inc.start_epoch_ms ? new Date(inc.start_epoch_ms).toLocaleString(undefined, { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : (inc.time || 'Recorded'),
                                severity: sevUpper,
                                status: String(inc.status || 'OPEN').toUpperCase(),
                                confidence: (inc.confidence !== undefined && inc.confidence !== null) ? Number(inc.confidence) : null,
                                mitre: inc.mitre || (inc.mitre_technique_id ? {
                                    id: inc.mitre_technique_id,
                                    name: inc.mitre_technique_name || 'Wireless Attack',
                                    tactic: inc.mitre_tactic || 'Impact'
                                } : null),
                                remediation_steps: remSteps
                            };
                        });
                        this.incidentManager.incidents = normalizedIncidents;
                        if (typeof this.incidentManager.syncCounterFromIncidents === 'function') {
                            this.incidentManager.syncCounterFromIncidents();
                        }
                        this.incidentManager.renderIncidentsTable();
                        this.incidentManager.updateKpiCard();
                    }
                })
                .catch((err) => {
                    if (err && err.name === 'AbortError') return;
                });

            const hydrateTasks = [telPromise, incPromise];
            if (mode === 'LIVE') {
                hydrateTasks.push(
                    fetch(`${apiBase}/api/hardware/whitelist`, { signal })
                        .then(async (wlRes) => {
                            if (!wlRes.ok) return;
                            const wlData = await wlRes.json();
                            if (Array.isArray(wlData) && this._hydrateToken === currentHydrateToken) {
                                this.nvsWhitelist = wlData;
                                this.renderNvsWhitelistTable();
                            }
                        })
                        .catch((err) => {
                            if (err && err.name === 'AbortError') return;
                        })
                );
            }

            await Promise.allSettled(hydrateTasks);

            const benchPanel = document.getElementById('panel-benchmark');
            if (benchPanel && (benchPanel.classList.contains('active') || benchPanel.style.display === 'flex')) {
                requestAnimationFrame(() => {
                    this.computeAndRenderDetectorMetrics();
                    this.renderThresholdSweepChart();
                    if (this.evaluationManager) this.evaluationManager.loadAblationTable();
                });
            }

            // Phase 2 (Background History Append for depth === 0 or depth > 100)
            if (
                this._hydrateToken === currentHydrateToken &&
                (depth === 0 || isNaN(depth) || depth > 100) &&
                this.allWindows.length > 0 &&
                (this.ledgerTotalCount === 0 || this.ledgerTotalCount > this.allWindows.length)
            ) {
                phase2Launched = true;
                this.runPhase2HistoryAppend(mode, depth, currentHydrateToken, signal);
            }
        } finally {
            if (!phase2Launched && this._hydrateToken === currentHydrateToken) {
                this._phase2Loading = false;
                this.updateLedgerPaginationControls();
            }
            if (resolveInitialHydrate) {
                resolveInitialHydrate();
                resolveInitialHydrate = null;
            }
            if (wasRunning && typeof this.startSimulation === 'function') {
                this.startSimulation();
            }
        }
    }

    setMode(newMode, skipHydrate = false) {
        const modeChanged = Boolean(this.mode && newMode !== this.mode);
        if (modeChanged) {
            this._hydrateToken = (this._hydrateToken || 0) + 1;
            this._ledgerPageToken = (this._ledgerPageToken || 0) + 1;
            if (this._hydrateAbortController) {
                this._hydrateAbortController.abort();
                this._hydrateAbortController = null;
            }
            if (this._ledgerPageAbortController) {
                this._ledgerPageAbortController.abort();
                this._ledgerPageAbortController = null;
            }
            this.allWindows = [];
            this.windowCount = 0;
            this.isWarmup = true;
            this.ledgerTotalCount = 0;
            this.ledgerOffset = 0;
            this._vscrollRows = null;
            this._phase2Loading = false;
            if (this.chart) this.chart.clear();
            if (this.tableManager && typeof this.tableManager.clear === 'function') {
                this.tableManager.clear();
            }
            const pageInfo = document.getElementById('ledgerPageInfo');
            if (pageInfo) pageInfo.textContent = 'Loading latest windows...';
            this.updateLedgerPaginationControls();
            if (this.incidentManager) {
                this.incidentManager.incidents = [];
                this.incidentManager.selectedIncident = null;
                this.incidentManager.unacknowledgedCount = 0;
                this.incidentManager.trustedAps = (newMode === 'SIMULATION' && typeof this.incidentManager.getDefaultSimulationTrustedAps === 'function')
                    ? this.incidentManager.getDefaultSimulationTrustedAps()
                    : [];
                this.incidentManager.renderTrustedApsTable();
                this.incidentManager.renderIncidentsTable();
                this.incidentManager.renderDefensivePlaybook(null);
                this.incidentManager.updateKpiCard();
            }
            this.nvsWhitelist = newMode === 'SIMULATION'
                ? [{ ssid: 'Campus-Corp-Secure', bssid: '00:14:2D:E1:92:40' }]
                : [];
            this.renderNvsWhitelistTable();
            this.updateNvsWhitelistStatus();
        }
        this.mode = newMode;
        localStorage.setItem('nexus_active_mode', newMode);

        if (this.assistant && typeof this.assistant.switchMode === 'function') {
            this.assistant.switchMode(newMode);
        } else if (window.nexusAssistant && typeof window.nexusAssistant.switchMode === 'function') {
            window.nexusAssistant.switchMode(newMode);
        }

        if (modeChanged && !skipHydrate && (newMode === 'SIMULATION' || newMode === 'LIVE')) {
            this.hydrateFromBackend();
        }

        // Mode-aware hardware groupbox visibility (hide hardware-only panels in Simulation/Replay)
        const scanBox = document.getElementById('groupboxScanStrategy');
        const nvsBox = document.getElementById('groupboxNvsWhitelist');
        const sdBox = document.getElementById('groupboxSdLogs');
        const isLive = newMode === 'LIVE';
        if (scanBox) {
            scanBox.style.display = isLive ? 'flex' : 'none';
            scanBox.style.opacity = '1.0';
        }
        if (nvsBox) {
            nvsBox.style.display = isLive ? 'flex' : 'none';
            nvsBox.style.opacity = '1.0';
        }
        if (sdBox) {
            sdBox.style.display = isLive ? 'flex' : 'none';
            sdBox.style.opacity = '1.0';
        }

        // Load mode-specific settings profile
        this.loadModeSettings(newMode);
        if (this.settingsManager) {
            if (typeof this.settingsManager.loadMlStatus === 'function') {
                this.settingsManager.loadMlStatus();
            }
            if ((newMode === 'SIMULATION' || newMode === 'LIVE') && typeof this.settingsManager.refreshDatabaseStatus === 'function') {
                this.settingsManager.refreshDatabaseStatus();
            }
        }

        const warningStrip = document.getElementById('modeWarningStrip');
        const warningText = document.getElementById('modeWarningText');
        const warningTag = warningStrip ? warningStrip.querySelector('.strip-tag') : null;
        const btnConnect = document.getElementById('btnConnectSerial');
        const syntheticActions = document.getElementById('syntheticActions');
        const replayToolbar = document.getElementById('replayToolbar');

        const btnSim = document.getElementById('btnModeSim');
        const btnLive = document.getElementById('btnModeLive');
        const btnReplay = document.getElementById('btnModeReplay');
        const btnRunDemo = document.getElementById('btnRunDemo');
        const btnStartPause = document.getElementById('btnStartPause');
        const btnResetLab = document.getElementById('btnResetLab');
        const btnToggleLab = document.getElementById('btnToggleLabMode');
        const menuRunDemo = document.getElementById('menuRunDemoScenario');
        const menuToggleLab = document.getElementById('menuToggleLab');
        const selReloadDepth = document.getElementById('selectReloadDepth');
        const btnReloadHistory = document.getElementById('btnReloadHistory');
        const btnExportCsv = document.getElementById('btnExportCsv');
        const btnExportJson = document.getElementById('btnExportJson');
        const btnLearnEnv = document.getElementById('btnLearnEnvironment') || document.getElementById('btnLearnSafeAps');
        const triageActionIds = [
            'btnAckInc', 'btnFpInc', 'btnResolveInc',
            'btnAckIncident', 'btnFalsePositive', 'btnResolveIncident',
            'btnFlyoutAck', 'btnFlyoutFp', 'btnFlyoutRes'
        ];

        if (btnSim) btnSim.classList.toggle('active', newMode === 'SIMULATION');
        if (btnLive) btnLive.classList.toggle('active', newMode === 'LIVE');
        if (btnReplay) btnReplay.classList.toggle('active', newMode === 'REPLAY');
        if (btnRunDemo) btnRunDemo.style.display = (newMode === 'SIMULATION') ? 'inline-flex' : 'none';
        if (btnStartPause) btnStartPause.style.display = (newMode === 'SIMULATION') ? 'inline-flex' : 'none';
        if (btnResetLab) btnResetLab.style.display = (newMode === 'SIMULATION') ? 'inline-flex' : 'none';
        if (btnToggleLab) btnToggleLab.style.display = (newMode === 'SIMULATION') ? 'inline-flex' : 'none';
        if (menuRunDemo) menuRunDemo.disabled = (newMode !== 'SIMULATION');
        if (menuToggleLab) menuToggleLab.disabled = (newMode !== 'SIMULATION');
        if (selReloadDepth) selReloadDepth.disabled = (newMode === 'REPLAY');
        if (btnReloadHistory) btnReloadHistory.disabled = (newMode === 'REPLAY');
        if (btnExportCsv) btnExportCsv.style.display = (newMode === 'REPLAY') ? 'none' : 'inline-flex';
        if (btnExportJson) btnExportJson.style.display = (newMode === 'REPLAY') ? 'none' : 'inline-flex';
        if (btnLearnEnv) {
            btnLearnEnv.disabled = (newMode === 'REPLAY');
            btnLearnEnv.style.display = (newMode === 'REPLAY') ? 'none' : 'inline-flex';
        }
        triageActionIds.forEach(id => {
            const el = document.getElementById(id);
            if (el) {
                el.disabled = (newMode === 'REPLAY');
                el.style.display = (newMode === 'REPLAY') ? 'none' : '';
            }
        });
        if (this.incidentManager && this.incidentManager.selectedIncident) {
            this.incidentManager.renderDefensivePlaybook(this.incidentManager.selectedIncident);
        }
        this.applyLabModeVisibility();

        const cardStorage = document.getElementById('cardStorageRetention');
        const cardMl = document.getElementById('cardAdaptiveMlCalibration');
        if (cardStorage) cardStorage.style.display = (newMode === 'REPLAY') ? 'none' : '';
        if (cardMl) cardMl.style.display = (newMode === 'REPLAY') ? 'none' : '';
        this.updateNodeStatusDisplay();

        if (replayToolbar) {
            replayToolbar.style.display = newMode === 'REPLAY' ? 'flex' : 'none';
        }

        if (newMode === 'SIMULATION') {
            if (this.serialReceiver && this.serialReceiver.port) {
                this.serialReceiver.disconnect();
            }
            this.stopReplay();
            if (btnConnect) btnConnect.style.display = 'none';
            if (syntheticActions) syntheticActions.style.display = this.labMode ? 'flex' : 'none';

            if (warningStrip) warningStrip.className = 'warning-strip simulation-mode';
            if (warningTag) warningTag.textContent = '[SIMULATION MODE]';
            if (warningText) warningText.textContent = 'SYNTHETIC TEST DATA: Values on this console are generated synthetically in-browser to demonstrate the detection pipeline. They are not measured physical RF results.';

            this.updateOperationalKpis();
            this.updateNodeHealthCard();
        } else if (newMode === 'LIVE') {
            this.stopSimulation();
            this.stopReplay();
            if (btnConnect) btnConnect.style.display = 'inline-flex';
            if (syntheticActions) syntheticActions.style.display = 'none';

            if (warningStrip) warningStrip.className = 'warning-strip live-mode';
            if (warningTag) warningTag.textContent = '[LIVE HARDWARE INGEST]';
            if (warningText) warningText.textContent = 'ACTIVE USB SERIAL TELEMETRY: Ingesting 2.4 GHz RF frames from ESP32-S3 sensing node at 115200 baud.';

            this.updateOperationalKpis();
            this.updateNodeHealthCard();
        } else if (newMode === 'REPLAY') {
            if (this.serialReceiver && this.serialReceiver.port) {
                this.serialReceiver.disconnect();
            }
            this.stopSimulation();
            if (btnConnect) btnConnect.style.display = 'none';
            if (syntheticActions) syntheticActions.style.display = 'none';

            if (warningStrip) warningStrip.className = 'warning-strip replay-mode';
            if (warningTag) warningTag.textContent = '[REPLAY MODE]';
            if (warningText) warningText.textContent = 'CSV TELEMETRY REPLAY: Stepping through recorded telemetry windows from historical dataset.';

            this.updateOperationalKpis();
            this.updateNodeHealthCard();
        }
    }

    handleSerialStateChange(stateStr) {
        if (this.mode === 'LIVE') {
            this.updateOperationalKpis();
            this.updateNodeHealthCard();
        }
        const btnConnect = document.getElementById('btnConnectSerial');
        if (btnConnect) {
            if (this.serialReceiver.port || stateStr === 'ACTIVE_MONITORING') {
                btnConnect.innerHTML = '&#x25A0; Disconnect ESP32';
                btnConnect.classList.add('tool-btn-danger');
            } else {
                btnConnect.innerHTML = '&#x25CE; Connect ESP32';
                btnConnect.classList.remove('tool-btn-danger');
            }
        }
    }

    handleSerialError(errInfo) {
        this.serialErrorCount = errInfo.totalErrors || 0;
        this.droppedFramesCount = errInfo.droppedFrames || 0;
        this.overflowCount = errInfo.overflowCount || 0;
        this.updateOperationalKpis();
        this.updateNodeHealthCard();
    }

    updateOperationalKpis(currentThreat = 'NORMAL') {
        // 1. Link Health
        const kpiLinkStatus = document.getElementById('kpiLinkStatus');
        const kpiLinkBaud = document.getElementById('kpiLinkBaud');
        const statusNode = document.getElementById('statusNode');
        const statusTelemetry = document.getElementById('statusTelemetry');
        const linkDot = document.querySelector('#statusPanelLink .status-panel-indicator');

        if (this.mode === 'LIVE') {
            const hasReceived = this.windowCount > 0;
            const isMonitoring = this.serialReceiver.state === 'ACTIVE_MONITORING';
            if (hasReceived) {
                this.updateNodeStatusDisplay();
            } else {
                const statusText = `NODE: ${this.serialReceiver.state.replace('_', ' ')}`;
                const statusClass = isMonitoring ? 'text-sky' : 'text-amber';
                const dotClass = isMonitoring ? 'status-panel-dot-sky' : 'status-panel-dot-amber';

                if (kpiLinkStatus) {
                    kpiLinkStatus.textContent = statusText;
                    kpiLinkStatus.className = `status-panel-val ${statusClass}`;
                }
                if (statusNode) {
                    statusNode.textContent = statusText;
                    statusNode.className = `status-panel-val ${statusClass}`;
                }
                if (linkDot) {
                    linkDot.className = `status-panel-indicator ${dotClass}`;
                }
            }
        } else if (this.mode === 'REPLAY') {
            const statusText = 'NODE: REPLAY ACTIVE';
            if (kpiLinkStatus) {
                kpiLinkStatus.textContent = statusText;
                kpiLinkStatus.className = 'status-panel-val text-sky';
            }
            if (statusNode) {
                statusNode.textContent = statusText;
                statusNode.className = 'status-panel-val text-sky';
            }
            if (linkDot) {
                linkDot.className = 'status-panel-indicator status-panel-dot-sky';
            }
        } else {
            this.updateNodeStatusDisplay();
        }

        if (statusTelemetry) {
            statusTelemetry.classList.toggle('active-reception', this.windowCount > 0);
        }

        if (kpiLinkBaud) {
            kpiLinkBaud.textContent = `115200 8-N-1 | DROPS: ${this.droppedFramesCount} | ERRORS: ${this.serialErrorCount}`;
        }

        // 2. Active Threat Level
        const kpiThreat = document.getElementById('kpiThreatLevel');
        const kpiThreatDesc = document.getElementById('kpiThreatDesc');
        if (kpiThreat && kpiThreatDesc) {
            if (currentThreat === 'CRITICAL') {
                kpiThreat.textContent = 'CRITICAL';
                kpiThreat.className = 'kpi-value text-rose';
                kpiThreatDesc.textContent = 'CORRELATED ATTACK ACTIVE';
            } else if (currentThreat === 'ELEVATED') {
                kpiThreat.textContent = 'ELEVATED';
                kpiThreat.className = 'kpi-value text-amber';
                kpiThreatDesc.textContent = 'STATISTICAL ANOMALY DETECTED';
            } else {
                kpiThreat.textContent = 'NORMAL';
                kpiThreat.className = 'kpi-value text-emerald';
                kpiThreatDesc.textContent = 'ZERO CORRELATED ANOMALIES';
            }
        }

        // 3. Baseline State
        const kpiBase = document.getElementById('kpiBaselineState');
        const kpiBaseSub = document.getElementById('kpiBaselineSubtext');
        if (kpiBase && kpiBaseSub) {
            if (this.isWarmup && this.sessionWindowCount < this.warmupWindows) {
                kpiBase.textContent = `WARMUP [${this.sessionWindowCount}/${this.warmupWindows}]`;
                kpiBase.className = 'status-panel-val text-amber';
                kpiBaseSub.textContent = 'CONVERGING DISTRIBUTIONS';
            } else {
                kpiBase.textContent = 'ACTIVE (STABLE)';
                kpiBase.className = 'status-panel-val text-emerald';
                kpiBaseSub.textContent = `EWMA α=${this.alpha.toFixed(2)} | Z-THRESH ${this.zThreshold.toFixed(1)}σ`;
            }
        }

        // Legacy / secondary counters
        const wProcessed = document.getElementById('metricWindowsProcessed');
        if (wProcessed) wProcessed.textContent = this.windowCount;
        const aCount = document.getElementById('metricAlertCount');
        if (aCount) aCount.textContent = this.allEvents.length;
        const nfcCount = document.getElementById('metricNfcReads');
        if (nfcCount) nfcCount.textContent = this.nfcCount;
        this.updateNvsWhitelistStatus();
    }

    updateNodeHealthCard() {
        const stateEl = document.getElementById('nodeHealthState');
        const rateEl = document.getElementById('nodeIngestRate');
        const lastFrameEl = document.getElementById('nodeLastFrameTime');
        const warmupText = document.getElementById('nodeWarmupText');
        const warmupBar = document.getElementById('nodeWarmupBar');

        const isWarmedUp = (!this.isWarmup) || (this.sessionWindowCount >= this.warmupWindows);
        const progressWin = isWarmedUp ? this.warmupWindows : Math.min(this.sessionWindowCount, this.warmupWindows);
        const percent = Math.round((progressWin / this.warmupWindows) * 100);

        if (stateEl) {
            if (this.mode === 'LIVE') {
                stateEl.textContent = this.serialReceiver.state === 'ACTIVE_MONITORING' ? 'CONNECTED 115200' : this.serialReceiver.state;
                stateEl.className = `node-state-pill ${this.serialReceiver.state === 'ACTIVE_MONITORING' ? 'pill-active' : 'pill-warmup'}`;
            } else if (this.mode === 'REPLAY') {
                stateEl.textContent = 'REPLAY 115200';
                stateEl.className = 'node-state-pill pill-active';
            } else {
                stateEl.textContent = isWarmedUp ? 'SIMULATION ACTIVE' : `WARMUP [${this.sessionWindowCount}/${this.warmupWindows}]`;
                stateEl.className = `node-state-pill ${isWarmedUp ? 'pill-active' : 'pill-warmup'}`;
            }
        }

        if (rateEl) {
            rateEl.textContent = '1.0 frames/s';
        }

        if (lastFrameEl) {
            lastFrameEl.textContent = new Date().toLocaleTimeString();
        }

        if (warmupText) {
            warmupText.textContent = `${progressWin}/${this.warmupWindows} Win (${percent}%)`;
        }

        if (warmupBar) {
            warmupBar.style.width = `${percent}%`;
            if (isWarmedUp) {
                warmupBar.style.backgroundColor = 'var(--status-emerald)';
            } else {
                warmupBar.style.backgroundColor = 'var(--status-amber)';
            }
        }
    }

    rearmLiveWarmup() {
        this.windowCount = 0;
        this.sessionWindowCount = 0;
        this.isWarmup = true;
        this.scanPlanDeployed = false;
        for (const feat of this.features) {
            this.baselines[feat] = { mean: 0.0, variance: 1.0, initialized: false };
        }
        this.updateOperationalKpis();
        this.updateNodeStatusDisplay();
        this.updateNodeHealthCard();
    }

    getLastContiguousLiveWin() {
        if (!Array.isArray(this.allWindows) || this.allWindows.length === 0) {
            return 0;
        }
        const ids = this.allWindows
            .map(w => Number(w.window_id ?? 0))
            .filter(id => Number.isFinite(id) && id > 0)
            .sort((a, b) => a - b);
        if (ids.length === 0) return 0;

        return ids[ids.length - 1];
    }

    async connectSerial() {
        if (this.serialReceiver && this.serialReceiver.port) {
            await this.serialReceiver.disconnect();
        } else {
            const needsHydrate = this.mode !== 'LIVE' || this.allWindows.length === 0;
            this.setMode('LIVE', needsHydrate);
            if (needsHydrate) {
                await this.hydrateFromBackend('live');
            }
            const lastKnownLiveWin = this.getLastContiguousLiveWin();
            if (lastKnownLiveWin === 0) {
                this.rearmLiveWarmup();
            } else {
                this.sessionWindowCount = Math.max(this.sessionWindowCount || 0, this.allWindows.length);
                this.isWarmup = this.sessionWindowCount < this.warmupWindows;
                this.updateOperationalKpis();
                this.updateNodeStatusDisplay();
                this.updateNodeHealthCard();
            }
            const connected = await this.serialReceiver.connect(115200);
            if (connected && this.serialReceiver.sendSerialCommand) {
                await new Promise(resolve => setTimeout(resolve, 150));
                if (lastKnownLiveWin === 0) {
                    await this.serialReceiver.sendSerialCommand({ cmd: 'win_reset' });
                } else {
                    this._sdSyncAddedCount = 0;
                    await this.serialReceiver.sendSerialCommand({ cmd: 'sd_sync', since_win: lastKnownLiveWin });
                }
            }
        }
    }

    updateStartPauseBtn(isRunning) {
        const btn = document.getElementById('btnStartPause');
        if (!btn) return;
        const label = btn.querySelector('.btn-label');
        const icon = document.getElementById('iconStartPause');
        if (label) {
            label.textContent = isRunning ? 'Pause' : 'Resume';
        } else {
            btn.textContent = isRunning ? '\u23F8 Pause' : '\u25B6 Resume';
        }
        if (icon) {
            icon.innerHTML = isRunning
                ? '<rect x="2" y="2" width="3" height="8" fill="currentColor"/><rect x="7" y="2" width="3" height="8" fill="currentColor"/>'
                : '<polygon points="3,2 10,6 3,10" fill="currentColor"/>';
        }
    }

    updateReplayBtn(isPlaying) {
        const btn = document.getElementById('btnReplayPlayPause');
        if (!btn) return;
        const label = btn.querySelector('.btn-label');
        const icon = document.getElementById('iconReplayPlayPause');
        if (label) {
            label.textContent = isPlaying ? 'Pause' : 'Play';
        } else {
            btn.textContent = isPlaying ? '\u23F8 Pause' : '\u25B6 Play';
        }
        if (icon) {
            icon.innerHTML = isPlaying
                ? '<rect x="2" y="2" width="3" height="8" fill="currentColor"/><rect x="7" y="2" width="3" height="8" fill="currentColor"/>'
                : '<polygon points="3,2 10,6 3,10" fill="currentColor"/>';
        }
    }

    async toggleRun() {
        this.running = !this.running;
        this.updateStartPauseBtn(this.running);
        if (this.running && this.mode === 'SIMULATION') {
            await this.startSimulation();
        } else {
            this.stopSimulation();
        }
    }

    async startSimulation() {
        if (this.windowCount === 0) {
            if (this._initialHydratePromise) {
                await this._initialHydratePromise;
            }
            if (this.windowCount === 0) {
                try {
                    const resp = await fetch(`${this.getApiBase()}/api/telemetry/recent?mode=simulation&limit=1&compact=1`);
                    if (resp.ok) {
                        const rows = await resp.json();
                        if (Array.isArray(rows) && rows.length > 0) {
                            const latestId = Number(rows[0].window_id ?? rows[0].id ?? 0);
                            if (Number.isFinite(latestId) && latestId > 0) {
                                this.windowCount = Math.max(this.windowCount, latestId);
                                this.isWarmup = this.windowCount < this.warmupWindows;
                            }
                        }
                    }
                } catch (e) {
                    // Backend offline
                }
            }
        }
        this.running = true;
        this.updateStartPauseBtn(true);
        if (this.timer) clearInterval(this.timer);
        this.timer = setInterval(() => {
            const syntheticPayload = this.generateNextSyntheticWindow();
            this.handleTelemetryWindow(syntheticPayload, 'simulation (synthetic)');
        }, 1000);
    }

    stopSimulation() {
        if (this.timer) {
            clearInterval(this.timer);
            this.timer = null;
        }
        this.running = false;
        this.updateStartPauseBtn(false);
    }

    toggleAttackLabelling() {
        this.activeAttackLabelling = !this.activeAttackLabelling;
        const btn = document.getElementById('btnLabelAttack');
        if (btn) {
            if (this.activeAttackLabelling) {
                btn.className = 'btn btn-danger active';
                btn.textContent = 'Attack running [active]';
            } else {
                btn.className = 'btn';
                btn.textContent = 'Label: attack running';
            }
        }
    }

    triggerSyntheticAttack(type) {
        if (type === 'deauth') {
            this.syntheticBurstType = 'deauth';
            this.syntheticBurstRemaining = 6;
        } else if (type === 'rogue') {
            this.syntheticBurstType = 'rogue';
            this.syntheticBurstRemaining = 2;
        } else if (type === 'ble') {
            this.syntheticBurstType = 'ble';
            this.syntheticBurstRemaining = 4;
        }
    }

    generateNextSyntheticWindow() {
        const i = this.windowCount;
        let payload = {
            deauth: (i % 7 === 0) ? 1 : 0,
            mgmt: 80 + ((3 * i) % 5) - 2,
            ble: 25 + ((2 * i) % 5) - 2,
            rogue: 0,
            nfc: 0,
            rssi: -66 - (i % 4),
            is_attack_labelled: this.activeAttackLabelling ? 1 : 0
        };

        if (this.syntheticBurstRemaining > 0) {
            payload.is_attack_labelled = 1;
            if (this.syntheticBurstType === 'deauth') {
                payload.deauth = 15;
                payload.mgmt = 144;
            } else if (this.syntheticBurstType === 'rogue') {
                payload.rogue = 1;
                payload.mgmt = 86;
            } else if (this.syntheticBurstType === 'ble') {
                payload.ble = 190;
            }
            this.syntheticBurstRemaining--;
        }

        return payload;
    }

    processSyntheticWindow(isAttack = false) {
        let payload;
        if (isAttack) {
            payload = this.generateNextSyntheticWindow();
        } else {
            const i = this.windowCount;
            payload = {
                deauth: 0,
                mgmt: 80 + ((3 * i) % 5) - 2,
                ble: 25 + ((2 * i) % 5) - 2,
                rogue: 0,
                nfc: 0,
                rssi: -66 - (i % 4),
                is_attack_labelled: 0
            };
        }
        this.handleTelemetryWindow(payload, 'simulation (synthetic)');
        if (this.isWarmup && this.incidentManager && this.incidentManager.incidents.length === 0) {
            this.incidentManager.renderIncidentsTable();
        }
        return payload;
    }

    processTelemetryWindow(payload, source = 'live (serial)') {
        const res = this.handleTelemetryWindow(payload, source);
        if (this.isWarmup && this.incidentManager && this.incidentManager.incidents.length === 0) {
            this.incidentManager.renderIncidentsTable();
        }
        return res;
    }

    updateBaselineStatusUI() {
        this.updateOperationalKpis();
        this.updateNodeHealthCard();
        if (this.incidentManager) {
            this.incidentManager.renderIncidentsTable();
        }
    }

    renderMatrixChart() {
        if (this.chart) {
            this.chart.render();
        }
    }

    handleTelemetryWindow(payload, source, options = {}) {
        const silent = Boolean(options && options.silent);
        if (source === 'sd_sync') {
            const syncWinId = parseInt(payload.win ?? payload.window_id, 10);
            if (Number.isFinite(syncWinId) && this.allWindows.some(w => Number(w.window_id) === syncWinId)) {
                return;
            }
            this._sdSyncAddedCount = (this._sdSyncAddedCount || 0) + 1;
        }
        let recordWinId;
        if (typeof payload.win !== 'undefined' && payload.win !== null) {
            recordWinId = parseInt(payload.win, 10);
            if (source === 'live (serial)' && Number.isFinite(recordWinId) && recordWinId <= 1 && this.windowCount > 1) {
                this.rearmLiveWarmup();
            }
            this.windowCount = source === 'sd_sync' ? Math.max(this.windowCount, recordWinId) : recordWinId;
        } else if (typeof payload.window_id !== 'undefined' && payload.window_id !== null) {
            recordWinId = parseInt(payload.window_id, 10);
            this.windowCount = source === 'sd_sync' ? Math.max(this.windowCount, recordWinId) : recordWinId;
        } else {
            this.windowCount++;
            recordWinId = this.windowCount;
        }
        this.sessionWindowCount++;
        const nfcCount = parseInt(payload.nfc, 10) || 0;
        if (nfcCount > 0) {
            this.nfcCount += nfcCount;
            if (!silent) this.flashNfcActivity(nfcCount);
        }

        // Parse scan_mode and pri_ch from incoming telemetry frames
        if (typeof payload.scan_mode !== 'undefined') {
            const sm = payload.scan_mode;
            this.scanMode = (sm === 1 || sm === '1' || sm === 'tiered' || sm === 'adaptive') ? 'TIERED' : 'ROUND-ROBIN';
        }
        if (typeof payload.pri_ch !== 'undefined') {
            this.primaryChannel = parseInt(payload.pri_ch, 10) || this.primaryChannel;
        } else if (typeof payload.ch !== 'undefined' && this.scanMode === 'TIERED') {
            this.primaryChannel = parseInt(payload.ch, 10) || this.primaryChannel;
        }

        if (!silent) {
            // Update status bar item #statusNode with current mode
            this.updateNodeStatusDisplay();

            const statusTelemetry = document.getElementById('statusTelemetry');
            if (statusTelemetry) {
                statusTelemetry.classList.add('active-reception');
            }
        }

        const wasWarmup = this.isWarmup;
        const isWarmedUp = (!this.isWarmup) || (this.sessionWindowCount >= this.warmupWindows);
        if (isWarmedUp) {
            this.isWarmup = false;
        }

        // Adaptive Automation: On transition from WARMUP to ACTIVE, fetch scan plan and dispatch to ESP32
        if (wasWarmup && isWarmedUp && !this.scanPlanDeployed) {
            this.scanPlanDeployed = true;
            if (!silent) this.fetchAndDeployAdaptiveScanPlan();
        }

        if (!silent) {
            // Incident table dynamic warmup update and transition
            if (this.isWarmup && this.incidentManager && this.incidentManager.incidents.length === 0) {
                this.incidentManager.renderIncidentsTable();
            } else if (wasWarmup && isWarmedUp && this.incidentManager) {
                this.incidentManager.renderIncidentsTable();
            }
        }
        const isAttackLabelled = (typeof payload.is_attack_labelled !== 'undefined')
            ? parseInt(payload.is_attack_labelled, 10)
            : (this.activeAttackLabelling ? 1 : 0);

        const currentFlags = {};
        const metrics = {};

        // 1. EWMA baseline evaluation and z-score calculation
        for (const feat of this.features) {
            const obs = parseInt(payload[feat], 10) || 0;
            const b = this.baselines[feat];

            if (!b.initialized) {
                b.mean = obs;
                b.variance = 1.0;
                b.initialized = true;
            }

            const sd = Math.max(Math.sqrt(Math.max(b.variance, 0.0)), this.stdDevFloor);
            const z = (obs - b.mean) / sd;

            metrics[feat] = {
                observed: obs,
                baseline_mean: parseFloat(b.mean.toFixed(2)),
                baseline_sd: parseFloat(sd.toFixed(2)),
                z_score: parseFloat(z.toFixed(2))
            };

            let flagged = false;
            if (isWarmedUp) {
                if (feat === 'rogue') {
                    flagged = (obs >= 1);
                } else if (feat === 'deauth') {
                    flagged = (z > this.zThreshold && obs >= 3);
                } else {
                    flagged = (z > this.zThreshold);
                }
            }

            currentFlags[feat] = flagged;

            // Freeze baseline during detected anomaly to prevent model poisoning
            if (!flagged) {
                const diff = obs - b.mean;
                b.mean = (this.alpha * b.mean) + ((1.0 - this.alpha) * obs);
                b.variance = (this.alpha * b.variance) + ((1.0 - this.alpha) * diff * diff);
            }
        }

        // 2. Multi-signal correlation across 3 windows
        this.recentFlags.push({ window: recordWinId, flags: currentFlags, metrics });
        if (this.recentFlags.length > 3) this.recentFlags.shift();

        const distinctFlagged = new Set();
        let maxZ = 0.0;
        let rogueActive = false;

        for (const rf of this.recentFlags) {
            for (const f of this.features) {
                if (rf.flags[f]) {
                    distinctFlagged.add(f);
                    if (rf.metrics[f].z_score > maxZ) maxZ = rf.metrics[f].z_score;
                    if (f === 'rogue') rogueActive = true;
                }
            }
        }

        const correlationFire = (distinctFlagged.size >= 2) || (maxZ >= 8.0) || rogueActive;
        const inCooldown = (recordWinId - this.lastEventWindow) <= this.cooldownWindows;

        // Detector flags for benchmark comparison
        const flagFixed = isWarmedUp ? (payload.deauth >= this.fixedThreshold ? 1 : 0) : 0;
        const flagAdaptive = isWarmedUp ? (Object.values(currentFlags).some(v => v) ? 1 : 0) : 0;
        const flagNexus = (isWarmedUp && correlationFire) ? 1 : 0;

        // Trigger Synthetic Workstation Audio Radar on anomaly trigger
        if (!silent && isWarmedUp && (correlationFire || flagAdaptive === 1)) {
            if (window.audioRadar) {
                window.audioRadar.playThreatChirp("HIGH");
            }
        }

        let alertRecord = null;
        if (isWarmedUp && correlationFire && !inCooldown) {
            this.lastEventWindow = recordWinId;
            this.eventCounter++;

            const n = Math.max(distinctFlagged.size, 1);
            let conf = 0.45 + (0.20 * (n - 1)) + (0.04 * Math.min(maxZ, 10.0));
            if (rogueActive) conf += 0.15;
            conf = Math.min(0.99, conf);

            const severity = conf >= 0.85 ? 'high' : (conf >= 0.65 ? 'medium' : 'low');

            let eventType = 'Management frame anomaly';
            let typeKey = 'mgmt';
            if (rogueActive) {
                eventType = 'Possible evil-twin access point';
                typeKey = 'rogue';
            } else if (distinctFlagged.has('deauth')) {
                eventType = 'Deauthentication burst';
                typeKey = 'deauth';
            } else if (distinctFlagged.has('ble')) {
                eventType = 'BLE advertisement flood';
                typeKey = 'ble';
            }

            const evidenceFeatures = [];
            for (const f of distinctFlagged) {
                evidenceFeatures.push({
                    feature: f,
                    observed: metrics[f].observed,
                    baseline_mean: metrics[f].baseline_mean,
                    baseline_sd: metrics[f].baseline_sd,
                    z_score: metrics[f].z_score
                });
            }

            alertRecord = {
                id: `EV-${String(this.eventCounter).padStart(3, '0')}`,
                window: recordWinId,
                window_id: recordWinId,
                time: new Date().toISOString(),
                type: eventType,
                type_key: typeKey,
                severity: severity,
                confidence: conf,
                data_source: source,
                evidence: {
                    features: evidenceFeatures,
                    signals_correlated: distinctFlagged.size
                },
                explanation: this.generateRuleExplanation(eventType, evidenceFeatures)
            };

            this.allEvents.push(alertRecord);
            if (this.allEvents.length > 500) {
                this.allEvents.shift();
            }
            if (!silent) {
                this.tableManager.addAlertEvent(alertRecord);
            }

            // Hook Incident Management Workflow & Audio Alerts
            const incident = this.incidentManager.createIncidentFromAlert(alertRecord, { silent });
            if (incident && source !== 'replay.csv' && this.mode !== 'REPLAY') {
                this.syncIncidentToBackend(alertRecord, incident);
            }
        }

        // 3. Update Primary Stacked 4-Signal Canvas Chart
        if (!silent) {
            this.chart.addMultiPoint({
                window_id: recordWinId,
                is_attack_labelled: isAttackLabelled,
                signals: {
                    deauth: { observed: payload.deauth || 0, mean: this.baselines.deauth.mean, sd: Math.max(Math.sqrt(this.baselines.deauth.variance), this.stdDevFloor), flagged: currentFlags.deauth, z: metrics.deauth.z_score },
                    mgmt:   { observed: payload.mgmt || 0,   mean: this.baselines.mgmt.mean,   sd: Math.max(Math.sqrt(this.baselines.mgmt.variance), this.stdDevFloor),   flagged: currentFlags.mgmt,   z: metrics.mgmt.z_score },
                    ble:    { observed: payload.ble || 0,    mean: this.baselines.ble.mean,    sd: Math.max(Math.sqrt(this.baselines.ble.variance), this.stdDevFloor),    flagged: currentFlags.ble,    z: metrics.ble.z_score },
                    rogue:  { observed: payload.rogue || 0,  mean: this.baselines.rogue.mean,  sd: Math.max(Math.sqrt(this.baselines.rogue.variance), this.stdDevFloor),  flagged: currentFlags.rogue,  z: metrics.rogue.z_score }
                }
            });
        }

        // 4. Update Tables & Status
        let windowState = isWarmedUp ? 'ACTIVE' : `WARMUP [${this.sessionWindowCount}/${this.warmupWindows}]`;
        if (isWarmedUp) {
            if (currentFlags.deauth) windowState = 'ANOMALY_DEAUTH';
            else if (currentFlags.rogue) windowState = 'ANOMALY_ROGUE';
            else if (currentFlags.ble) windowState = 'ANOMALY_BLE';
            else if (currentFlags.mgmt) windowState = 'ANOMALY_MGMT';
        }

        const isSimSource = this.mode === 'SIMULATION' && String(source).includes('simulation');
        const rssiVal = (payload.rssi !== undefined && payload.rssi !== null && payload.rssi !== 0) ? payload.rssi : (isSimSource ? -68 : null);
        const dominantZ = this.getDominantZScore([
            metrics.deauth.z_score,
            metrics.mgmt.z_score,
            metrics.ble.z_score,
            metrics.rogue.z_score
        ]);

        const newRow = {
            window_id: recordWinId,
            rssi: rssiVal,
            z_score: dominantZ,
            deauth_rate: payload.deauth || 0,
            state: windowState
        };
        if (!silent && this.ledgerOffset === 0) {
            if (this._vscrollRows) {
                this._vscrollRows.unshift(newRow);
                this.renderVirtualTelemetryWindow();
            } else {
                this.tableManager.addTelemetryRow(newRow);
            }
        }

        // Store window record
        const windowRecord = {
            window_id: recordWinId,
            epoch_ms: Date.now(),
            data_source: source,
            payload,
            metrics,
            flags: currentFlags,
            z_scores: {
                deauth: metrics.deauth.z_score,
                mgmt: metrics.mgmt.z_score,
                ble: metrics.ble.z_score,
                rogue: metrics.rogue.z_score
            },
            is_attack_labelled: isAttackLabelled,
            flag_fixed: flagFixed,
            flag_adaptive: flagAdaptive,
            flag_nexus: flagNexus
        };
        this.allWindows.push(windowRecord);
        const maxWinCap = parseInt(document.getElementById('inputMaxWindows')?.value || '500', 10) || 500;
        if (!this.allWindowsHydratedAll && this.ledgerPageSize !== 0 && this.allWindows.length > maxWinCap) {
            this.allWindows.shift();
        }

        // Asynchronously dispatch window to backend SQLite database (never persist Replay CSV)
        if (source !== 'replay.csv' && this.mode !== 'REPLAY') {
            this.syncWindowToBackend(windowRecord);
        }

        if (!silent) {
            // Update Benchmark Metrics
            this.computeAndRenderDetectorMetrics();

            // Update Operational KPI Strip
            let currentThreat = 'NORMAL';
            if (correlationFire) currentThreat = 'CRITICAL';
            else if (Object.values(currentFlags).some(v => v)) currentThreat = 'ELEVATED';

            this.updateOperationalKpis(currentThreat);
            this.updateNodeHealthCard();

            // Synchronize Operations Console
            if (this.opsConsole) {
                this.opsConsole.refreshViews();
            }
        }
    }

    async syncWindowToBackend(windowRecord) {
        if (windowRecord.data_source === 'replay.csv' || this.mode === 'REPLAY') return;
        const isSim = String(windowRecord.data_source || '').startsWith('simulation');
        if (isSim && this._ingestInFlight) return;

        const p = windowRecord.payload || windowRecord;
        const isLive = this.mode !== 'SIMULATION';
        const rssiVal = (p.rssi !== undefined && p.rssi !== null && !(isLive && p.rssi === 0)) ? p.rssi : null;
        const flatPayload = {
            window_id: windowRecord.window_id,
            deauth: p.deauth ?? 0,
            mgmt: p.mgmt ?? 0,
            ble: p.ble ?? 0,
            rogue: p.rogue ?? 0,
            nfc: p.nfc ?? 0,
            ch: p.ch ?? 1,
            bssid_cnt: p.bssid_cnt ?? 0,
            rssi: rssiVal,
            rssi_avg: rssiVal,
            data_source: windowRecord.data_source || (this.mode === 'SIMULATION' ? 'simulation' : 'live'),
            is_attack_labelled: windowRecord.is_attack_labelled ?? 0
        };

        const postIngest = async (timeoutMs) => {
            const controller = new AbortController();
            const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
            try {
                await fetch(`${this.getApiBase()}/api/telemetry/ingest`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-Nexus-Key': 'nexus-local-dev-token'
                    },
                    body: JSON.stringify(flatPayload),
                    signal: controller.signal
                });
            } catch (err) {
                // Non-blocking: fail quietly if backend offline
            } finally {
                clearTimeout(timeoutId);
            }
        };

        if (isSim) {
            this._ingestInFlight = true;
            try {
                await postIngest(4000);
            } finally {
                this._ingestInFlight = false;
            }
        } else {
            this._liveIngestQueue = (this._liveIngestQueue || Promise.resolve()).then(() => postIngest(5000));
            await this._liveIngestQueue;
        }
    }

    async syncIncidentToBackend(alertRecord, incident) {
        const dbMode = this.mode === 'SIMULATION' ? 'simulation' : 'live';
        if (alertRecord) alertRecord.data_source = dbMode;
        if (incident) incident.data_source = dbMode;
        try {
            await fetch(`${this.getApiBase()}/api/incidents/sync?mode=${dbMode}`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Nexus-Key': 'nexus-local-dev-token'
                },
                body: JSON.stringify({ alert: alertRecord, incident })
            });
        } catch (err) {
            // Non-blocking: fail quietly if backend offline
        }
    }

    flashNfcActivity(count) {
        const badge = document.getElementById('nfcActivityBadge');
        if (!badge) return;
        badge.textContent = `NFC: READ (+${count})`;
        badge.classList.add('active-nfc');
        if (this.nfcTimer) clearTimeout(this.nfcTimer);
        this.nfcTimer = setTimeout(() => {
            badge.textContent = 'NFC: IDLE';
            badge.classList.remove('active-nfc');
        }, 1500);
    }

    updateNodeStatusDisplay() {
        const statusNode = document.getElementById('statusNode');
        const kpiLinkStatus = document.getElementById('kpiLinkStatus');
        const linkDot = document.querySelector('#statusPanelLink .status-panel-indicator');

        let modeLabel = '';
        if (this.mode === 'REPLAY') {
            modeLabel = 'NODE: REPLAY CSV (OFFLINE)';
        } else if (this.scanMode === 'TIERED') {
            const ch = this.primaryChannel || 6;
            modeLabel = `NODE: ESP32-S3 | TIERED [CH:${ch} (85%) / PATROL (15%)]`;
        } else {
            modeLabel = `NODE: ESP32-S3 | ROUND-ROBIN`;
        }

        if (statusNode) {
            statusNode.textContent = modeLabel;
            statusNode.className = 'status-panel-val text-emerald';
            statusNode.style.display = '';
        }
        if (kpiLinkStatus) {
            kpiLinkStatus.textContent = modeLabel;
            kpiLinkStatus.className = 'status-panel-val text-emerald';
        }
        if (linkDot) {
            linkDot.className = 'status-panel-indicator status-panel-dot-emerald';
        }
    }

    async fetchAndDeployAdaptiveScanPlan() {
        try {
            const resp = await fetch('http://127.0.0.1:8000/api/telemetry/scan-plan');
            if (resp.ok) {
                const plan = await resp.json();
                if (plan) {
                    const primaryCh = plan.primary_ch || 6;
                    this.scanMode = 'TIERED';
                    this.primaryChannel = primaryCh;
                    this.updateNodeStatusDisplay();

                    const selMode = document.getElementById('selectScanMode');
                    const selCh = document.getElementById('selectPrimaryChannel');
                    if (selMode) selMode.value = 'adaptive';
                    if (selCh) selCh.value = String(primaryCh);

                    if (this.serialReceiver && this.serialReceiver.port) {
                        const serialCmd = {
                            cmd: 'scan_plan',
                            primary_ch: primaryCh,
                            dwell_primary_ms: plan.dwell_primary_ms || 1700,
                            dwell_patrol_ms: plan.dwell_patrol_ms || 50
                        };
                        await this.serialReceiver.sendSerialCommand(serialCmd);
                    }

                    if (this.opsConsole) {
                        this.opsConsole.showToast('SCAN PLAN ADAPTED', `Baseline active. Deployed tiered plan: CH ${primaryCh} (85%), Patrol (15%).`, 'success');
                    }
                }
            }
        } catch (err) {
            // Fail quietly if backend offline
        }
    }

    async deployScanPlan() {
        const selMode = document.getElementById('selectScanMode');
        const selCh = document.getElementById('selectPrimaryChannel');
        const mode = selMode ? selMode.value : 'adaptive';
        const chVal = selCh ? selCh.value : 'auto';

        let targetCh = 6;
        if (chVal !== 'auto') {
            targetCh = parseInt(chVal, 10) || 6;
        } else {
            try {
                const resp = await fetch('http://127.0.0.1:8000/api/telemetry/scan-plan');
                if (resp.ok) {
                    const plan = await resp.json();
                    if (plan && plan.primary_ch) targetCh = plan.primary_ch;
                }
            } catch (e) {}
        }

        let serialCmd = null;
        if (mode === 'round_robin') {
            this.scanMode = 'ROUND-ROBIN';
            serialCmd = { cmd: 'scan_reset', mode: 'round_robin' };
        } else {
            this.scanMode = 'TIERED';
            this.primaryChannel = targetCh;
            serialCmd = {
                cmd: 'scan_plan',
                primary_ch: targetCh,
                dwell_primary_ms: 1700,
                dwell_patrol_ms: 50
            };
        }

        this.updateNodeStatusDisplay();

        let serialOk = false;
        if (this.serialReceiver && this.serialReceiver.port) {
            serialOk = await this.serialReceiver.sendSerialCommand(serialCmd);
        }

        try {
            if (mode !== 'round_robin') {
                await fetch('http://127.0.0.1:8000/api/telemetry/scan-plan', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-Nexus-Key': 'nexus-local-dev-token'
                    },
                    body: JSON.stringify({
                        primary_ch: targetCh,
                        dwell_primary_ms: 1700,
                        dwell_patrol_ms: 50
                    })
                });
            }
        } catch (err) {
            // Non-blocking
        }

        if (this.opsConsole) {
            const desc = mode === 'round_robin'
                ? 'Deployed Uniform Round-Robin (1–13).'
                : `Deployed Tiered Plan: Primary CH ${targetCh} (85%), Patrol (15%).`;
            this.opsConsole.showToast('SCAN STRATEGY DEPLOYED', desc + (serialOk ? ' [Sent via Serial]' : ''), 'info');
        }
    }

    renderNvsWhitelistTable() {
        const tbody = document.getElementById('nvsWhitelistBody');
        if (!tbody) return;

        if (this.nvsWhitelist.length === 0) {
            tbody.innerHTML = `
                <tr>
                    <td colspan="3" style="text-align: center; color: var(--text-muted); padding: 8px;">
                        No whitelisted APs in device NVS.
                    </td>
                </tr>
            `;
            return;
        }

        tbody.innerHTML = this.nvsWhitelist.map((item, idx) => `
            <tr>
                <td style="color: var(--text-white); font-weight: 500;">${item.ssid}</td>
                <td class="font-mono text-sky">${item.bssid}</td>
                <td style="text-align: center;">
                    <button class="expand-row-btn" data-wl-idx="${idx}" title="Remove entry" style="color: var(--status-rose);">&#x2715;</button>
                </td>
            </tr>
        `).join('');

        tbody.querySelectorAll('button[data-wl-idx]').forEach(btn => {
            btn.onclick = (e) => {
                e.stopPropagation();
                const idx = parseInt(btn.dataset.wlIdx, 10);
                this.removeNvsWhitelistItem(idx);
            };
        });
    }

    updateNvsWhitelistStatus() {
        const badge = document.getElementById('statusNvsWhitelist');
        if (badge) {
            const count = this.nvsWhitelist ? this.nvsWhitelist.length : 0;
            badge.textContent = `NVS WL: ${count} ACTIVE`;
            badge.className = count > 0 ? 'status-indicator font-mono text-emerald' : 'status-indicator font-mono text-muted';
        }
    }

    async commitNvsWhitelist() {
        const inputSsid = document.getElementById('inputWhitelistSsid');
        const inputBssid = document.getElementById('inputWhitelistBssid');
        const ssid = inputSsid ? inputSsid.value.trim() : '';
        const bssid = inputBssid ? inputBssid.value.trim().toUpperCase() : '';

        if (!ssid || !bssid) {
            if (this.opsConsole) {
                this.opsConsole.showToast('NVS WHITELIST', 'Both SSID and BSSID (MAC) are required.', 'error');
            }
            return;
        }

        // Validate MAC address format AA:BB:CC:DD:EE:FF
        const macRegex = /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/;
        if (!macRegex.test(bssid)) {
            if (this.opsConsole) {
                this.opsConsole.showToast('NVS WHITELIST', 'Invalid BSSID format. Use AA:BB:CC:DD:EE:FF.', 'error');
            }
            return;
        }

        // Add or replace entry
        const existingIdx = this.nvsWhitelist.findIndex(item => item.bssid === bssid);
        if (existingIdx >= 0) {
            this.nvsWhitelist[existingIdx].ssid = ssid;
        } else {
            this.nvsWhitelist.push({ ssid, bssid });
        }

        if (inputSsid) inputSsid.value = '';
        if (inputBssid) inputBssid.value = '';

        this.renderNvsWhitelistTable();
        this.updateNvsWhitelistStatus();

        // 1. Dispatch Web Serial downlink command to ESP32
        if (this.serialReceiver && this.serialReceiver.port && this.serialReceiver.sendSerialCommand) {
            await this.serialReceiver.sendSerialCommand({ cmd: 'wl_add', ssid, bssid });
        }

        // 2. Sync to Backend SQLite API
        try {
            await fetch('http://127.0.0.1:8000/api/hardware/whitelist', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Nexus-Key': 'nexus-local-dev-token'
                },
                body: JSON.stringify({ ssid, bssid })
            });
        } catch (e) {
            // Non-blocking fail quietly if backend offline
        }

        if (this.opsConsole) {
            this.opsConsole.showToast('NVS FLASH', `Committed ${ssid} [${bssid}] to ESP32 NVS.`, 'info');
        }
    }

    async purgeNvsWhitelist() {
        this.nvsWhitelist = [];
        this.renderNvsWhitelistTable();
        this.updateNvsWhitelistStatus();

        // 1. Dispatch Web Serial downlink command to ESP32
        if (this.serialReceiver && this.serialReceiver.port && this.serialReceiver.sendSerialCommand) {
            await this.serialReceiver.sendSerialCommand({ cmd: 'wl_clear' });
        }

        // 2. Sync to Backend SQLite API
        try {
            await fetch('http://127.0.0.1:8000/api/hardware/whitelist', {
                method: 'DELETE',
                headers: {
                    'X-Nexus-Key': 'nexus-local-dev-token'
                }
            });
        } catch (e) {
            // Non-blocking fail quietly if backend offline
        }

        if (this.opsConsole) {
            this.opsConsole.showToast('NVS FLASH', 'Purged all whitelisted AP entries from ESP32 NVS.', 'warning');
        }
    }

    requireSerialConnected() {
        if (this.serialReceiver && this.serialReceiver.port && this.serialReceiver.sendSerialCommand) {
            return true;
        }
        if (this.opsConsole) {
            this.opsConsole.showToast('SERIAL DISCONNECTED', 'Connect ESP32-S3 over Web Serial (115200 baud) first.', 'warning');
        }
        this.showWin32Dialog('Web Serial Not Connected', `
            <div style="font-size: 11px; line-height: 1.5;">
                Connect the ESP32-S3 hardware node over USB Serial (115200 baud) in <strong>Live Serial</strong> mode before accessing MicroSD logs.
            </div>
        `);
        return false;
    }

    async checkSdStatus() {
        if (!this.requireSerialConnected()) return;
        const statusEl = document.getElementById('sdLogStatus');
        if (statusEl) statusEl.textContent = 'SD: QUERYING...';
        await this.serialReceiver.sendSerialCommand({ cmd: 'sd_info' });
    }

    async startSdDownload(fileType) {
        if (!this.requireSerialConnected()) return;
        if (this.sdTransfer.active) {
            if (this.opsConsole) {
                this.opsConsole.showToast('SD TRANSFER', 'A MicroSD log transfer is already in progress.', 'warning');
            }
            return;
        }
        const targetFile = fileType === 'csv' ? 'csv' : 'jsonl';
        this.sdTransfer = { active: true, file: targetFile, buffer: '' };
        const progEl = document.getElementById('sdTransferProgress');
        if (progEl) progEl.textContent = `Starting /nexus_logs.${targetFile} (0 bytes)...`;
        await this.serialReceiver.sendSerialCommand({ cmd: 'sd_read', file: targetFile, offset: 0, limit: 256 });
    }

    confirmDeleteSdLogs() {
        if (!this.requireSerialConnected()) return;
        this.showWin32Dialog('Confirm MicroSD Log Deletion', `
            <div style="font-size: 11px; line-height: 1.5; margin-bottom: 10px;">
                Delete <code>/nexus_logs.jsonl</code> and <code>/nexus_logs.csv</code> from the ESP32 MicroSD card? This cannot be undone.
            </div>
            <div style="display: flex; justify-content: flex-end; gap: 6px;">
                <button id="btnConfirmSdDeleteAction" class="tool-btn tool-btn-danger">Delete SD Logs</button>
            </div>
        `);
        const btnConfirm = document.getElementById('btnConfirmSdDeleteAction');
        if (btnConfirm) {
            btnConfirm.onclick = async () => {
                const modal = document.getElementById('win32Modal');
                if (modal) modal.style.display = 'none';
                await this.serialReceiver.sendSerialCommand({ cmd: 'sd_del' });
            };
        }
    }

    async scanDiscoveredAps() {
        if (!this.serialReceiver || !this.serialReceiver.port || !this.serialReceiver.sendSerialCommand) {
            if (this.opsConsole) {
                this.opsConsole.showToast('NVS WHITELIST', 'Connect ESP32-S3 over Live Serial first.', 'warning');
            }
            return;
        }
        await this.serialReceiver.sendSerialCommand({ cmd: 'get_aps' });
    }

    populateDiscoveredAps(aps) {
        const list = Array.isArray(aps) ? aps : [];
        this.discoveredAps = list;
        const selects = [
            document.getElementById('selectDiscoveredAp'),
            document.getElementById('selectTrustedDiscoveredAp')
        ].filter(Boolean);

        selects.forEach(select => {
            select.innerHTML = '';
            const defaultOpt = document.createElement('option');
            defaultOpt.value = '';
            defaultOpt.textContent = list.length > 0
                ? `-- Select Discovered AP (${list.length}) --`
                : '-- No APs Discovered --';
            select.appendChild(defaultOpt);

            list.forEach(ap => {
                if (!ap || !ap.bssid) return;
                const ssid = typeof ap.ssid === 'string' ? ap.ssid : '';
                const bssid = String(ap.bssid).toUpperCase();
                const ch = ap.ch !== undefined ? ap.ch : '?';
                const opt = document.createElement('option');
                opt.value = bssid;
                opt.dataset.ssid = ssid;
                opt.dataset.ch = ap.ch !== undefined ? String(ap.ch) : '';
                opt.textContent = `${ssid || '<Hidden SSID>'} (${bssid} | CH ${ch})`;
                select.appendChild(opt);
            });
        });
    }

    handleSerialControl(payload) {
        if (payload.type === 'ap_list' && Array.isArray(payload.aps)) {
            this.populateDiscoveredAps(payload.aps);
            return;
        }
        if (payload.type === 'sd_sync_line' && payload.data) {
            this.handleTelemetryWindow(payload.data, 'sd_sync');
            return;
        }
        if (payload.type === 'sd_sync_done') {
            if (this.allWindows.length > 0) {
                this.allWindows.sort((a, b) => Number(a.window_id ?? 0) - Number(b.window_id ?? 0));
                const latestLiveWin = this.allWindows.reduce((maxId, w) => {
                    const wid = Number(w.window_id ?? 0);
                    const isSdSync = String(w.data_source || '') === 'sd_sync';
                    return (!isSdSync && Number.isFinite(wid) && wid > maxId) ? wid : maxId;
                }, 0);
                if (latestLiveWin > 0) {
                    this.windowCount = latestLiveWin;
                } else {
                    const maxAny = Number(this.allWindows[this.allWindows.length - 1].window_id ?? 0);
                    if (Number.isFinite(maxAny) && maxAny > 0) this.windowCount = maxAny;
                }
                if (typeof this.rebuildChartFromWindows === 'function') {
                    this.rebuildChartFromWindows(this.allWindows);
                } else if (this.chart) {
                    this.chart.render();
                }
                this.ledgerOffset = 0;
                this.renderTelemetryPage(0);
                this.syncAnomalyAlertsLogFromWindows();
            }
            const addedCount = Number(this._sdSyncAddedCount ?? 0);
            if (this.opsConsole && addedCount > 0) {
                this.opsConsole.showToast('SD SYNC', `Synced ${addedCount} missed window(s) from ESP32 MicroSD.`, 'info');
            }
            return;
        }

        const statusEl = document.getElementById('sdLogStatus');
        const progEl = document.getElementById('sdTransferProgress');

        if (payload.sd_info !== undefined) {
            const info = (typeof payload.sd_info === 'object' && payload.sd_info !== null) ? payload.sd_info : payload;
            const ready = Boolean(info.ready ?? info.ok ?? payload.sd_info === true);
            const jsonlBytes = Number(info.jsonl_bytes ?? payload.jsonl_bytes ?? 0);
            const csvBytes = Number(info.csv_bytes ?? payload.csv_bytes ?? 0);
            if (statusEl) {
                statusEl.textContent = ready
                    ? `SD: READY | JSONL: ${jsonlBytes.toLocaleString()} B | CSV: ${csvBytes.toLocaleString()} B`
                    : 'SD: MISSING';
            }
            return;
        }

        if (payload.sd_chunk !== undefined) {
            if (!this.sdTransfer.active) return;
            const chunkData = typeof payload.data === 'string' ? payload.data : '';
            const offset = Number(payload.offset ?? 0);
            const len = Number(payload.len ?? chunkData.length);
            const transferred = offset + len;

            this.sdTransfer.buffer += chunkData;
            if (progEl) {
                progEl.textContent = `Downloading /nexus_logs.${this.sdTransfer.file}: ${transferred.toLocaleString()} bytes`;
            }

            if (!payload.eof) {
                this.serialReceiver.sendSerialCommand({
                    cmd: 'sd_read',
                    file: this.sdTransfer.file,
                    offset: transferred,
                    limit: 256
                });
            } else {
                const fileName = this.sdTransfer.file === 'csv' ? 'nexus_logs.csv' : 'nexus_logs.jsonl';
                const mimeType = this.sdTransfer.file === 'csv' ? 'text/csv;charset=utf-8' : 'application/x-ndjson;charset=utf-8';
                const blob = new Blob([this.sdTransfer.buffer], { type: mimeType });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = fileName;
                document.body.appendChild(a);
                a.click();
                a.remove();
                URL.revokeObjectURL(url);

                const finalBytes = this.sdTransfer.buffer.length;
                this.sdTransfer = { active: false, file: null, buffer: '' };
                if (progEl) progEl.textContent = `Completed ${fileName} (${finalBytes.toLocaleString()} bytes)`;
                if (this.opsConsole) {
                    this.opsConsole.showToast('SD DOWNLOAD', `Downloaded ${fileName} (${finalBytes.toLocaleString()} bytes).`, 'success');
                }
            }
            return;
        }

        if (payload.sd_del !== undefined) {
            if (statusEl) statusEl.textContent = 'SD: LOGS DELETED';
            if (progEl) progEl.textContent = 'Idle';
            if (this.opsConsole) {
                this.opsConsole.showToast('SD LOGS', 'ESP32 MicroSD black-box logs deleted.', 'warning');
            }
            this.checkSdStatus();
        }
    }

    removeNvsWhitelistItem(index) {
        if (index >= 0 && index < this.nvsWhitelist.length) {
            const removed = this.nvsWhitelist.splice(index, 1)[0];
            this.renderNvsWhitelistTable();
            this.updateNvsWhitelistStatus();
            if (this.opsConsole) {
                this.opsConsole.showToast('NVS FLASH', `Removed ${removed.ssid} from whitelist.`, 'info');
            }
        }
    }

    registerOperatorFalsePositive(incident) {
        this.operatorFalsePositives.add(incident.id);
        this.computeAndRenderDetectorMetrics();
    }

    computeAndRenderDetectorMetrics() {
        const postWarmupWindows = this.allWindows.filter(w => w.window_id > this.warmupWindows);
        const labelledAttacksCount = postWarmupWindows.filter(w => w.is_attack_labelled === 1).length;

        // Group contiguous attack episodes
        const attackEpisodes = [];
        let currentEpisode = null;

        for (let i = 0; i < postWarmupWindows.length; i++) {
            const w = postWarmupWindows[i];
            if (w.is_attack_labelled === 1) {
                if (!currentEpisode) {
                    currentEpisode = { startIndex: i, startWindow: w.window_id, windows: [w] };
                } else {
                    currentEpisode.windows.push(w);
                }
            } else {
                if (currentEpisode) {
                    attackEpisodes.push(currentEpisode);
                    currentEpisode = null;
                }
            }
        }
        if (currentEpisode) {
            attackEpisodes.push(currentEpisode);
        }

        const totalEpisodes = attackEpisodes.length;

        const evaluateDetector = (flagKey) => {
            let tp = 0, fp = 0, tn = 0, fn = 0;
            for (const w of postWarmupWindows) {
                const actual = w.is_attack_labelled === 1;
                const pred = w[flagKey] === 1;
                if (actual && pred) tp++;
                else if (!actual && pred) fp++;
                else if (!actual && !pred) tn++;
                else if (actual && !pred) fn++;
            }

            // Adjust FP for operator confirmed false positives on NEXUS
            if (flagKey === 'flag_nexus') {
                fp += this.operatorFalsePositives.size;
            }

            const precision = (tp + fp) > 0 ? (tp / (tp + fp)) : NaN;
            const recall = (tp + fn) > 0 ? (tp / (tp + fn)) : NaN;
            const f1 = (!isNaN(precision) && !isNaN(recall) && (precision + recall) > 0)
                ? (2 * precision * recall / (precision + recall))
                : NaN;
            const fpr = (fp + tn) > 0 ? (fp / (fp + tn)) : NaN;

            let attacksCaught = 0;
            let totalLatency = 0;
            for (const ep of attackEpisodes) {
                let firstFlagIndex = -1;
                for (let k = 0; k < ep.windows.length; k++) {
                    if (ep.windows[k][flagKey] === 1) {
                        firstFlagIndex = k;
                        break;
                    }
                }
                if (firstFlagIndex !== -1) {
                    attacksCaught++;
                    totalLatency += firstFlagIndex;
                }
            }

            const latency = attacksCaught > 0 ? (totalLatency / attacksCaught) : NaN;

            return {
                precision,
                recall,
                f1,
                fpr,
                attacks_caught: attacksCaught,
                total_attacks: totalEpisodes,
                latency
            };
        };

        const comparisonResults = {
            evaluated_windows: postWarmupWindows.length,
            labelled_attack_windows: labelledAttacksCount,
            fixed: evaluateDetector('flag_fixed'),
            adaptive: evaluateDetector('flag_adaptive'),
            nexus: evaluateDetector('flag_nexus')
        };

        this.tableManager.updateDetectorComparison(comparisonResults);

        // Update dedicated Benchmark view table (#benchmarkTableBody and #benchmarkMeta)
        const formatMetric = (val) => isNaN(val) ? '--' : val.toFixed(3);
        const formatLatency = (val) => isNaN(val) ? '--' : `${val.toFixed(1)} win`;

        const detectors = [
            { name: 'Fixed Threshold (deauth \u2265 5)', m: comparisonResults.fixed },
            { name: 'Adaptive EWMA (z > 3.5\u03C3)', m: comparisonResults.adaptive },
            { name: 'NEXUS AI (Adaptive + Freeze + Corr)', m: comparisonResults.nexus }
        ];

        let rowsHtml = '';
        for (const det of detectors) {
            const m = det.m || {};
            rowsHtml += `
                <tr>
                    <td style="font-weight: 600; color: var(--text-primary);">${det.name}</td>
                    <td class="font-mono">${formatMetric(m.precision)}</td>
                    <td class="font-mono">${formatMetric(m.recall)}</td>
                    <td class="font-mono" style="color: ${det.name.includes('NEXUS') ? 'var(--status-emerald)' : 'var(--text-secondary)'}; font-weight: 600;">${formatMetric(m.f1)}</td>
                    <td class="font-mono">${formatMetric(m.fpr)}</td>
                    <td class="font-mono">${m.attacks_caught || 0}/${m.total_attacks || 0}</td>
                    <td class="font-mono">${formatLatency(m.latency)}</td>
                </tr>
            `;
        }

        const benchTbody = document.getElementById('benchmarkTableBody');
        if (benchTbody) benchTbody.innerHTML = rowsHtml;

        const benchMeta = document.getElementById('benchmarkMeta');
        if (benchMeta) {
            benchMeta.textContent = `Evaluated windows: ${comparisonResults.evaluated_windows || 0} | Labelled attack windows: ${comparisonResults.labelled_attack_windows || 0}`;
        }

        // Dynamic Ablation Analysis Study update
        const dbMode = this.mode === 'SIMULATION' ? 'simulation' : 'live';
        fetch(`${this.getApiBase()}/api/evaluation/ablation?mode=${dbMode}`)
            .then(res => res.ok ? res.json() : null)
            .then(data => {
                if (data && data.configurations) {
                    const c = data.configurations;
                    const c1 = c.config_1_fixed_threshold || {};
                    const c2 = c.config_2_adaptive_no_freeze || {};
                    const c3 = c.config_3_adaptive_with_freeze || {};
                    const c4 = c.config_4_nexus_complete || {};
                    const c5 = c.config_5_hybrid_ewma_ml || {};

                    const setNum = (id, val) => {
                        const el = document.getElementById(id);
                        if (el && val !== undefined && val !== null && !isNaN(Number(val))) {
                            el.textContent = Number(val).toFixed(2);
                        }
                    };

                    setNum('ablFixedF1', c1.f1);
                    setNum('ablFixedFpr', c1.fpr);
                    setNum('ablNoFreezeF1', c2.f1);
                    setNum('ablNoFreezeFpr', c2.fpr);
                    setNum('ablFreezeF1', c3.f1);
                    setNum('ablFreezeFpr', c3.fpr);
                    setNum('ablFullF1', c4.f1);
                    setNum('ablNexusF1', c4.f1);
                    setNum('ablNexusFpr', c4.fpr);
                    setNum('abl5F1', c5.f1);
                    setNum('abl5Fpr', c5.fpr);

                    const setGain = (id, val) => {
                        const el = document.getElementById(id);
                        if (el && val !== undefined && val !== null) {
                            el.textContent = typeof val === 'number' ? `${val >= 0 ? '+' : ''}${val.toFixed(1)}%` : String(val);
                        }
                    };
                    setGain('ablFixedGain', c1.relative_gain);
                    setGain('ablNoFreezeGain', c2.relative_gain);
                    setGain('ablFreezeGain', c3.relative_gain);
                    setGain('ablFullGain', c4.relative_gain);
                    setGain('ablNexusGain', c4.relative_gain);
                    const c5Gain = (c5.relative_gain !== undefined && c5.relative_gain !== null)
                        ? c5.relative_gain
                        : (c1.f1 > 0 && c5.f1 !== undefined ? ((c5.f1 - c1.f1) / c1.f1) * 100 : null);
                    setGain('abl5Gain', c5Gain);
                }
            })
            .catch(() => {});
    }

    async renderThresholdSweepChart() {
        const canvas = document.getElementById('thresholdSweepCanvas');
        if (!canvas) return;

        let sweepResults = null;
        let optZ = 3.5;
        let optF1 = null;
        const dbMode = this.mode === 'SIMULATION' ? 'simulation' : 'live';

        const sweepController = new AbortController();
        const sweepTimeoutId = setTimeout(() => sweepController.abort(), 8000);
        try {
            const resp = await fetch(`${this.getApiBase()}/api/evaluation/threshold-sweep?mode=${dbMode}`, { signal: sweepController.signal });
            if (resp.ok) {
                const data = await resp.json();
                const hasLiveAttackWindows = dbMode === 'simulation' || (data && Number(data.labelled_attack_windows ?? 1) > 0);
                if (hasLiveAttackWindows && data && Array.isArray(data.sweep_results) && data.sweep_results.length > 0) {
                    sweepResults = data.sweep_results;
                    if (data.optimal_threshold) {
                        optZ = (data.optimal_threshold.z_threshold !== undefined && data.optimal_threshold.z_threshold !== null) ? Number(data.optimal_threshold.z_threshold) : 3.5;
                        optF1 = (data.optimal_threshold.f1 !== undefined && data.optimal_threshold.f1 !== null) ? Number(data.optimal_threshold.f1) : null;
                    }
                }
            }
        } catch (e) {
            // Standalone client fallback
        } finally {
            clearTimeout(sweepTimeoutId);
        }

        const container = canvas.parentElement;
        const rect = container ? container.getBoundingClientRect() : null;
        if (!rect || rect.width === 0) return;

        const dpr = window.devicePixelRatio || 1;
        const logicalWidth = rect.width;
        const logicalHeight = 240; // Lock strict logical height

        // Set physical pixel resolution
        canvas.width = Math.floor(logicalWidth * dpr);
        canvas.height = Math.floor(logicalHeight * dpr);

        const ctx = canvas.getContext('2d');
        // Reset context transform matrix to prevent scale compounding
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

        const w = logicalWidth;
        const h = logicalHeight;

        const padLeft = 45;
        const padRight = 20;
        const padTop = 32;
        const padBottom = 35;

        const plotW = w - padLeft - padRight;
        const plotH = h - padTop - padBottom;

        const isLight = document.documentElement.getAttribute('data-theme') === 'light';
        const gridColor = isLight ? '#e2e8f0' : 'rgba(255, 255, 255, 0.06)';
        const axisTextColor = isLight ? '#334155' : '#71717a';
        const precColor = isLight ? '#0284c7' : '#38bdf8';
        const recColor = isLight ? '#b45309' : '#f59e0b';
        const f1Color = isLight ? '#15803d' : '#22c55e';
        const legendTextColor = isLight ? '#334155' : '#cbd5e1';

        ctx.clearRect(0, 0, w, h);
        if (isLight) {
            ctx.fillStyle = '#ffffff';
            ctx.fillRect(0, 0, w, h);
        }

        if (dbMode !== 'simulation' && (!sweepResults || sweepResults.length === 0)) {
            ctx.fillStyle = axisTextColor;
            ctx.font = '11px Consolas, monospace';
            ctx.textAlign = 'center';
            ctx.fillText('No labelled live attack windows in nexus.db \u2014 switch to Simulation or label live attack windows to sweep', w / 2, h / 2);
            return;
        }

        // Horizontal grid lines
        ctx.strokeStyle = gridColor;
        ctx.lineWidth = 1;
        ctx.font = '10px Consolas, monospace';
        ctx.fillStyle = axisTextColor;
        ctx.textAlign = 'right';

        for (let yVal = 0; yVal <= 1.0; yVal += 0.25) {
            const y = padTop + plotH - (yVal * plotH);
            ctx.beginPath();
            ctx.moveTo(padLeft, y);
            ctx.lineTo(padLeft + plotW, y);
            ctx.stroke();
            ctx.fillText(yVal.toFixed(2), padLeft - 8, y + 3);
        }

        // Empirical or dynamic threshold sweep points (offline fallback only in SIMULATION mode)
        if (!sweepResults) {
            optZ = 3.5;
            optF1 = 0.96;
        }
        const sweepPoints = sweepResults ? sweepResults.map(r => ({
            z: r.z_threshold,
            prec: r.precision,
            rec: r.recall,
            f1: r.f1
        })) : [
            { z: 2.0, prec: 0.58, rec: 0.99, f1: 0.73 },
            { z: 2.5, prec: 0.72, rec: 0.98, f1: 0.83 },
            { z: 3.0, prec: 0.86, rec: 0.97, f1: 0.91 },
            { z: 3.5, prec: 0.97, rec: 0.95, f1: 0.96 },
            { z: 4.0, prec: 0.98, rec: 0.88, f1: 0.93 },
            { z: 4.5, prec: 0.99, rec: 0.76, f1: 0.86 },
            { z: 5.0, prec: 0.99, rec: 0.62, f1: 0.76 }
        ];

        // X-axis ticks (Z = min to max)
        const zMin = Math.min(...sweepPoints.map(p => p.z));
        const zMax = Math.max(...sweepPoints.map(p => p.z));
        ctx.textAlign = 'center';

        const stepZ = (zMax - zMin) > 0 ? (zMax - zMin) / 6 : 0.5;
        for (let zVal = zMin; zVal <= zMax + 0.01; zVal += stepZ) {
            const x = padLeft + ((zVal - zMin) / (zMax - zMin)) * plotW;
            ctx.beginPath();
            ctx.moveTo(x, padTop);
            ctx.lineTo(x, padTop + plotH);
            ctx.stroke();
            ctx.fillText(`${zVal.toFixed(1)}\u03C3`, x, padTop + plotH + 18);
        }

        // Optimal threshold vertical line
        const optX = padLeft + ((optZ - zMin) / (zMax - zMin)) * plotW;
        ctx.save();
        ctx.setLineDash([4, 4]);
        ctx.strokeStyle = f1Color;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.moveTo(optX, padTop);
        ctx.lineTo(optX, padTop + plotH);
        ctx.stroke();
        ctx.restore();

        ctx.fillStyle = f1Color;
        ctx.font = '600 10px Consolas, monospace';
        ctx.textAlign = 'left';
        const optF1Label = (optF1 !== null && Number.isFinite(optF1)) ? optF1.toFixed(2) : '--';
        ctx.fillText(`Optimal Z = ${optZ}\u03C3 (F1 = ${optF1Label})`, padLeft + 10, padTop - 12);

        // Helper to draw series curves
        const drawSeries = (key, color, lineWidth = 2) => {
            ctx.strokeStyle = color;
            ctx.lineWidth = lineWidth;
            ctx.beginPath();

            sweepPoints.forEach((pt, idx) => {
                const x = padLeft + ((pt.z - zMin) / (zMax - zMin)) * plotW;
                const y = padTop + plotH - (pt[key] * plotH);
                if (idx === 0) ctx.moveTo(x, y);
                else ctx.lineTo(x, y);
            });
            ctx.stroke();

            ctx.fillStyle = color;
            sweepPoints.forEach(pt => {
                const x = padLeft + ((pt.z - zMin) / (zMax - zMin)) * plotW;
                const y = padTop + plotH - (pt[key] * plotH);
                ctx.beginPath();
                ctx.arc(x, y, 3, 0, Math.PI * 2);
                ctx.fill();
            });
        };

        drawSeries('prec', precColor, 2);
        drawSeries('rec', recColor, 2);
        drawSeries('f1', f1Color, 2.5);

        // Legend at top-right
        ctx.font = '10px Consolas, monospace';
        ctx.textAlign = 'left';

        const legendItems = [
            { label: 'Precision', color: precColor },
            { label: 'Recall', color: recColor },
            { label: 'F1-Score', color: f1Color }
        ];

        let legX = padLeft + plotW - 180;
        legendItems.forEach(item => {
            ctx.fillStyle = item.color;
            ctx.beginPath();
            ctx.arc(legX, padTop - 15, 3.5, 0, Math.PI * 2);
            ctx.fill();

            ctx.fillStyle = legendTextColor;
            ctx.fillText(item.label, legX + 7, padTop - 12);
            legX += 58;
        });
    }

    generateRuleExplanation(eventType, evidenceFeatures) {
        const parts = evidenceFeatures.map(f => `${f.feature}=${f.observed} (baseline ${f.baseline_mean}, z=${f.z_score}\u03C3)`);
        const summary = parts.join('; ');

        if (eventType.includes('Deauthentication')) {
            return `A burst of 802.11 deauthentication frames was detected (${summary}). Deauthentication attacks forcibly disconnect legitimate clients prior to evil-twin association or denial of service. Suggested defensive action: Verify 802.11w Protected Management Frames (PMF) on access points and isolate transmitting RF source.`;
        } else if (eventType.includes('evil-twin')) {
            return `An unauthorized access point was detected transmitting a known network SSID (${summary}). Clients risk association with an adversary-controlled rogue node. Suggested defensive action: Inspect physical access point inventory and blacklist untrusted BSSID.`;
        } else if (eventType.includes('BLE')) {
            return `A high-rate flood of Bluetooth Low Energy advertisements was detected (${summary}). Suggested defensive action: Inspect physical proximity for unauthorized BLE transmitters or battery-exhaustion attacks.`;
        }
        return `Management frame rate exceeded statistical baseline threshold (${summary}). Suggested defensive action: Monitor RF frame spectrum for rogue injection.`;
    }

    // ==========================================
    // Replay Mode Engine
    // ==========================================

    handleCsvFileSelected(event) {
        const file = event.target.files[0];
        if (!file) return;

        const reader = new FileReader();
        reader.onload = (e) => {
            const text = e.target.result;
            this.parseReplayCsv(text);
        };
        reader.readAsText(file);
    }

    parseReplayCsv(csvText) {
        const lines = csvText.trim().split(/\r?\n/);
        if (lines.length < 2) {
            if (this.opsConsole) {
                this.opsConsole.showToast('REPLAY ERROR', 'CSV file contains no telemetry data rows.', 'danger');
            } else {
                this.showWin32Dialog('CSV Import Error', '<div style="font-size: 11px;">CSV file contains no telemetry data rows.</div>');
            }
            return;
        }

        const headers = lines[0].split(',').map(h => h.trim().replace(/^"|"$/g, ''));
        const deauthIdx = headers.indexOf('deauth');
        const mgmtIdx = headers.indexOf('mgmt');
        const bleIdx = headers.indexOf('ble');
        const rogueIdx = headers.indexOf('rogue');
        const nfcIdx = headers.indexOf('nfc');
        const rssiIdx = headers.indexOf('rssi');
        const attackIdx = headers.indexOf('is_attack_labelled');

        this.replayWindows = [];
        for (let i = 1; i < lines.length; i++) {
            const row = lines[i].split(',').map(c => c.trim().replace(/^"|"$/g, ''));
            if (row.length < headers.length) continue;

            this.replayWindows.push({
                deauth: parseInt(row[deauthIdx], 10) || 0,
                mgmt: parseInt(row[mgmtIdx], 10) || 80,
                ble: parseInt(row[bleIdx], 10) || 25,
                rogue: parseInt(row[rogueIdx], 10) || 0,
                nfc: parseInt(row[nfcIdx], 10) || 0,
                rssi: parseFloat(row[rssiIdx]) || -68,
                is_attack_labelled: attackIdx !== -1 ? (parseInt(row[attackIdx], 10) || 0) : 0
            });
        }

        this.replayIndex = 0;
        const scrubber = document.getElementById('replayScrubber');
        if (scrubber) {
            scrubber.max = this.replayWindows.length - 1;
            scrubber.value = 0;
        }
        this.updateReplayProgressText();
        this.setMode('REPLAY');
        this.resetTelemetryState();
        this.startReplayLoop();
    }

    startReplayLoop() {
        if (this.replayTimer) clearInterval(this.replayTimer);
        this.updateReplayBtn(true);

        this.replayTimer = setInterval(() => {
            if (this.replayIndex >= this.replayWindows.length) {
                this.stopReplay();
                return;
            }
            const payload = this.replayWindows[this.replayIndex];
            this.handleTelemetryWindow(payload, 'replay.csv');
            this.replayIndex++;

            const scrubber = document.getElementById('replayScrubber');
            if (scrubber) scrubber.value = this.replayIndex;
            this.updateReplayProgressText();
        }, this.replaySpeedMs);
    }

    stopReplay() {
        if (this.replayTimer) {
            clearInterval(this.replayTimer);
            this.replayTimer = null;
        }
        this.updateReplayBtn(false);
    }

    clearReplayCsv() {
        this.stopReplay();
        this.replayWindows = [];
        this.replayIndex = 0;

        const inputCsv = document.getElementById('inputCsvReplay');
        if (inputCsv) inputCsv.value = '';

        const scrubber = document.getElementById('replayScrubber');
        if (scrubber) {
            scrubber.min = 0;
            scrubber.max = 0;
            scrubber.value = 0;
        }

        const progressText = document.getElementById('replayProgressText');
        if (progressText) {
            progressText.textContent = '0 / 0';
        }

        this.resetTelemetryState();
    }

    toggleReplayPlayback() {
        if (this.replayTimer) {
            this.stopReplay();
        } else {
            this.startReplayLoop();
        }
    }

    handleReplayScrub(targetIndex) {
        this.stopReplay();
        if (!this.replayWindows || this.replayWindows.length === 0) {
            this.replayIndex = 0;
            this.updateReplayProgressText();
            return;
        }
        this.replayIndex = Math.max(0, Math.min(targetIndex, this.replayWindows.length - 1));
        this.resetTelemetryState();

        for (let i = 0; i <= this.replayIndex; i++) {
            this.handleTelemetryWindow(this.replayWindows[i], 'replay.csv', { silent: true });
        }

        // Single batch UI sync after silent replay loop
        this.rebuildChartFromWindows(this.allWindows);
        this.syncAnomalyAlertsLogFromWindows();
        this.ledgerOffset = 0;
        this.renderTelemetryPage(0);
        if (this.incidentManager) {
            this.incidentManager.updateKpiCard();
            this.incidentManager.renderIncidentsTable();
            if (this.incidentManager.incidents.length > 0) {
                this.incidentManager.selectIncident(this.incidentManager.incidents[0]);
            }
        }
        this.computeAndRenderDetectorMetrics();
        this.updateOperationalKpis();
        this.updateNodeHealthCard();
        this.updateReplayProgressText();
        if (this.opsConsole) {
            this.opsConsole.refreshViews();
        }
    }

    updateReplayProgressText() {
        const text = document.getElementById('replayProgressText');
        if (text) {
            text.textContent = `Win ${this.replayIndex} / ${this.replayWindows.length}`;
        }
    }

    resetTelemetryState() {
        this.windowCount = 0;
        this.sessionWindowCount = 0;
        this.nfcCount = 0;
        this.lastEventWindow = -999;
        this.eventCounter = 0;
        this.allWindows = [];
        this.allEvents = [];
        this.recentFlags = [];
        this.isWarmup = true;
        this.chart.clear();
        this.tableManager.clear();
        this.incidentManager.clear();
        this.operatorFalsePositives.clear();

        for (const feat of this.features) {
            this.baselines[feat] = { mean: 0.0, variance: 1.0, initialized: false };
        }
        this.scanPlanDeployed = false;
        this.scanMode = 'ROUND-ROBIN';
        this.primaryChannel = 6;
        this.updateOperationalKpis();
        this.updateNodeStatusDisplay();
        this.updateNodeHealthCard();
        if (this.opsConsole) {
            this.opsConsole.refreshViews();
        }
    }

    reset() {
        this.stopSimulation();
        this.stopReplay();
        this.resetTelemetryState();
        this.windowCount = 0;

        this.serialErrorCount = 0;
        this.droppedFramesCount = 0;
        this.overflowCount = 0;
        this.nfcTimer = null;

        // Scanning strategy state
        this.scanMode = 'ROUND-ROBIN';
        this.primaryChannel = 6;
        this.scanPlanDeployed = false;

        // Onboard NVS Flash AP Whitelist (seed demo entry strictly in Simulation mode)
        const initMode = localStorage.getItem('nexus_active_mode') || 'SIMULATION';
        this.nvsWhitelist = initMode === 'SIMULATION'
            ? [{ ssid: 'Campus-Corp-Secure', bssid: '00:14:2D:E1:92:40' }]
            : [];

        // Web Serial MicroSD download transfer state
        this.sdTransfer = { active: false, file: null, buffer: '' };

        this.running = false;
        this.updateStartPauseBtn(false);

        if (this.activeAttackLabelling) {
            this.toggleAttackLabelling();
        }

        this.computeAndRenderDetectorMetrics();
        this.renderNvsWhitelistTable();
        this.updateNvsWhitelistStatus();
        this.initMitreCardDrilldown();
    }

    exportJson() {
        const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(this.allEvents, null, 2));
        const a = document.createElement('a');
        a.setAttribute('href', dataStr);
        a.setAttribute('download', `nexus_events_${Date.now()}.json`);
        document.body.appendChild(a);
        a.click();
        a.remove();
    }

    exportCsv() {
        let csv = 'window_id,epoch_ms,data_source,deauth,mgmt,ble,rogue,nfc,rssi,is_attack_labelled,flag_fixed,flag_adaptive,flag_nexus,ewma_deauth_mean,z_deauth,z_mgmt,z_ble,z_rogue\n';
        for (const w of this.allWindows) {
            const p = w.payload;
            const m = w.metrics;
            csv += [
                w.window_id,
                w.epoch_ms,
                `"${w.data_source}"`,
                p.deauth || 0,
                p.mgmt || 0,
                p.ble || 0,
                p.rogue || 0,
                p.nfc || 0,
                (p.rssi !== undefined && p.rssi !== null && !(this.mode !== 'SIMULATION' && p.rssi === 0)) ? p.rssi : '',
                w.is_attack_labelled,
                w.flag_fixed,
                w.flag_adaptive,
                w.flag_nexus,
                (m && m.deauth) ? m.deauth.baseline_mean : 0.0,
                (m && m.deauth) ? m.deauth.z_score : 0.0,
                (m && m.mgmt) ? m.mgmt.z_score : 0.0,
                (m && m.ble) ? m.ble.z_score : 0.0,
                (m && m.rogue) ? m.rogue.z_score : 0.0
            ].join(',') + '\n';
        }

        const dataStr = 'data:text/csv;charset=utf-8,' + encodeURIComponent(csv);
        const a = document.createElement('a');
        a.setAttribute('href', dataStr);
        a.setAttribute('download', `nexus_telemetry_${Date.now()}.csv`);
        document.body.appendChild(a);
        a.click();
        a.remove();
    }
}

window.addEventListener('DOMContentLoaded', () => {
    try {
        window.nexusApp = new NexusApp();
    } catch (err) {
        console.error('[NEXUS] Initialization error:', err);
    }
});
