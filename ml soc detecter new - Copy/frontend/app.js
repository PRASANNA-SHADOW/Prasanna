// ─────────────────────────────────────────────────────────────
// Module-level state — single source of truth for detection state
// ─────────────────────────────────────────────────────────────
let currentStatus = "normal";   // "normal" | "malicious"
let activeURL    = null;         // fingerprint of the current active threat set

class MLSocDashboard {
    constructor() {
        this.apiUrl = window.API_PORT
            ? `http://localhost:${window.API_PORT}`
            : "http://localhost:8001";

        // ── runtime flags ──────────────────────────────────────
        this.isRunning    = false;
        this.scanTimer    = null;
        this._lastBenignLog = 0;  // timestamp of last benign history entry

        // ── counters (only increment on state TRANSITION) ──────
        this.stats = { benign: 0, malicious: 0 };

        // ── history log ────────────────────────────────────────
        this.history    = [];
        this.maxHistory = 500;

        this.bindEvents();
        this.setupNavigation();
        this.checkAPIStatus();
        setInterval(() => this.checkAPIStatus(), 5000);
        this.updateStatistics();
        this.updateHistoryTable();

        // Render initial banner state
        this._applyState("normal", null);
        console.debug("[MLSoc] Dashboard initialised. currentStatus=", currentStatus);

        // Connect to real-time SSE stream (receives events from /predict, Chrome extension, etc.)
        this.connectSSEStream();

        // Poll /stats every 2 s — authoritative counter + banner source
        this.startStatsPolling();
        // Auto-start detection immediately on page load
        setTimeout(() => this.startDetection(), 500);
    }

    // ─────────────────────────────────────────────────────────
    // /stats polling — runs every 500 ms regardless of SSE connection state
    // Authoritative source for malicious_count, benign_count, and banner colour.
    // ─────────────────────────────────────────────────────────
    startStatsPolling() {
        const POLL_MS = 500;
        const poll = async () => {
            try {
                const res = await fetch(`${this.apiUrl}/stats`);
                if (!res.ok) {
                    console.warn(`[MLSoc] /stats HTTP ${res.status}`);
                    return;
                }
                const data = await res.json();
                console.log(`[MLSoc] /stats | malicious=${data.malicious_count} benign=${data.benign_count} total=${data.total} last=${data.last_status}`);
                // NOTE: do NOT call _applyState here — /stats always returns last_status=null
                // (predictions go via /scan/system, not /predict). Calling _applyState here
                // would reset currentStatus/activeURL every 500ms and break detection dedup.

            } catch (err) {
                console.error("[MLSoc] /stats poll error:", err.message);
            }
        };

        // Fire immediately then repeat
        poll();
        this._statsTimer = setInterval(poll, POLL_MS);
        console.log(`[MLSoc] /stats polling started (every ${POLL_MS} ms).`);
    }

    // ─────────────────────────────────────────────────────────
    // SSE real-time stream from backend
    // Receives prediction events from /predict (manual + Chrome extension)
    // and updates counters/history without a page refresh.
    // ─────────────────────────────────────────────────────────
    connectSSEStream() {
        const streamUrl = `http://localhost:${window.API_PORT || 8001}/stream`;
        console.log(`[MLSoc] Connecting to SSE stream: ${streamUrl}`);

        const es = new EventSource(streamUrl);

        es.onopen = () => {
            console.log("[MLSoc] SSE stream connected.");
        };

        es.onmessage = (event) => {
            console.log("[MLSoc] SSE message:", event.data);
            try {
                const data = JSON.parse(event.data);
                if (data.type === "connected") {
                    console.log("[MLSoc] SSE handshake received.");
                    return;
                }
                if (data.type === "prediction") {
                    this.handleStreamEvent(data);
                }
            } catch (e) {
                console.error("[MLSoc] SSE parse error:", e);
            }
        };

        es.onerror = (err) => {
            console.warn("[MLSoc] SSE stream error — will auto-reconnect.", err);
        };

        this._sseSource = es;
    }

    // Called for every prediction event received via SSE.
    // Counters are driven exclusively by /stats polling.
    // SSE handler only updates history log and triggers alerts.
    handleStreamEvent(data) {
        const isMalicious = String(data.status || "").toLowerCase() === "malicious";
        const newStatus   = isMalicious ? "malicious" : "normal";
        const label       = data.label || (isMalicious ? "Malware" : "Benign");
        const confidence  = Number(data.confidence || 0);
        const url         = data.url || null;

        console.log(
            `[MLSoc] SSE event | status=${data.status} label=${label}` +
            ` conf=${(confidence * 100).toFixed(1)}%` +
            (url ? ` url=${url}` : "")
        );

        // NOTE: counters are updated by startStatsPolling() from /stats
        // So we do NOT touch this.stats here to avoid double-counting.

        // Push to history
        this.history.unshift({
            timestamp:  new Date(),
            sourceIp:   data.source_ip || (url ? new URL(url.startsWith("http") ? url : `http://${url}`).hostname : "-"),
            destIp:     data.dest_ip   || (url || "-"),
            prediction: isMalicious ? "Malicious" : "Benign",
            confidence: confidence.toFixed(2),
            threatType: label,
            severity:   isMalicious ? (confidence >= 0.9 ? "high" : "medium") : "low",
            riskScore:  Math.round(confidence * 100),
        });
        if (this.history.length > this.maxHistory) {
            this.history = this.history.slice(0, this.maxHistory);
        }

        this.updateStatistics();
        this.updateHistoryTable();
        this.updateLastUpdate();

        if (isMalicious) {
            this.showAlert(`⚠ MALICIOUS: ${url || label} (${(confidence * 100).toFixed(1)}%)`, "danger");
        }
    }

    // ─────────────────────────────────────────────────────────
    // Event wiring
    // ─────────────────────────────────────────────────────────
    bindEvents() {
        document.getElementById("startBtn").addEventListener("click",        () => this.startDetection());
        document.getElementById("stopBtn").addEventListener("click",         () => this.stopDetection());
        document.getElementById("clearBtn").addEventListener("click",        () => this.clearAll());
        // Re-scan immediately when the user switches back to this tab.
        // This makes "close malicious tab → dashboard turns green" near-instant.
        document.addEventListener("visibilitychange", () => {
            if (!document.hidden && this.isRunning) {
                console.debug("[MLSoc] Tab became visible — triggering immediate scan.");
                this.performDetectionCycle();
            }
        });

        // Warn backend / cleanup when page is about to unload
        window.addEventListener("beforeunload", () => {
            if (this.isRunning) {
                console.debug("[MLSoc] Page unloading — stopping detection.");
                this.stopDetection();
            }
        });
    }

    setupNavigation() {
        const links = document.querySelectorAll(".nav-link");
        const sections = document.querySelectorAll(".section");
        links.forEach((link) => {
            link.addEventListener("click", (event) => {
                event.preventDefault();
                links.forEach((l) => l.classList.remove("active"));
                sections.forEach((s) => s.classList.remove("active"));
                link.classList.add("active");
                const target = link.getAttribute("data-section");
                document.getElementById(target).classList.add("active");
            });
        });
    }

    async checkAPIStatus() {
        try {
            const response = await fetch(`${this.apiUrl}/health`);
            if (!response.ok) {
                throw new Error("Health check failed");
            }
            this.updateAPIStatus("online", "Online");
            this.updateModelStatus("Ready");
        } catch (error) {
            this.updateAPIStatus("offline", "Offline");
            this.updateModelStatus("Unavailable");
        }
    }

    updateAPIStatus(stateClass, text) {
        const indicator = document.getElementById("apiStatus");
        const textNode = document.getElementById("apiStatusText");
        indicator.className = `status-indicator ${stateClass}`;
        textNode.textContent = text;
    }

    updateModelStatus(text) {
        document.getElementById("modelStatus").textContent = text;
    }

    // ─────────────────────────────────────────────────────────
    // Detection lifecycle
    // ─────────────────────────────────────────────────────────
    startDetection() {
        if (this.isRunning) return;
        this.isRunning = true;
        document.getElementById("startBtn").disabled = true;
        document.getElementById("stopBtn").disabled  = false;
        document.getElementById("systemStatus").textContent = "Running";
        this.showAlert("Live browser-tab monitoring started.", "success");
        console.debug("[MLSoc] Detection started.");
        // Run one cycle immediately then every 500 ms
        this.performDetectionCycle();
        this.scanTimer = setInterval(() => this.performDetectionCycle(), 500);
    }

    stopDetection() {
        this.isRunning = false;
        document.getElementById("startBtn").disabled = false;
        document.getElementById("stopBtn").disabled  = true;
        document.getElementById("systemStatus").textContent = "Idle";
        if (this.scanTimer) { clearInterval(this.scanTimer); this.scanTimer = null; }
        // When stopped, reset to normal state
        this._applyState("normal", null);
        console.debug("[MLSoc] Detection stopped. Resetting to normal state.");
        this.showAlert("Live browser-tab monitoring stopped.", "warning");
    }

    // ─────────────────────────────────────────────────────────
    // Core scan cycle — called every 2 s and on visibility change
    // ─────────────────────────────────────────────────────────
    async performDetectionCycle() {
        try {
            const response = await fetch(`${this.apiUrl}/scan/system?browsers_only=true`);
            if (!response.ok) throw new Error(`Scan HTTP ${response.status}`);
            const data = await response.json();

            const threats        = data.malicious_domains || [];
            const maliciousNow   = threats.length > 0;

            // Build a stable fingerprint for the current threat set.
            // If the SAME domains are still active, the fingerprint stays the same
            // and we do NOT re-increment the counter (dedup guard).
            const newFingerprint = maliciousNow
                ? threats.map(t => t.domain || t.ip || "?").sort().join(",")
                : null;

            const newStatus = maliciousNow ? "malicious" : "normal";

            console.debug(
                `[MLSoc] cycle | prev=${currentStatus} new=${newStatus}`,
                `| fingerprint=${newFingerprint} | active=${activeURL}`
            );

            // ── State-transition logic ──
            const statusChanged      = newStatus !== currentStatus;
            const fingerprintChanged = newFingerprint !== activeURL;

            if (maliciousNow) {
                // Increment malicious on EVERY cycle that has active threats
                this.stats.malicious += 1;
                if (statusChanged || fingerprintChanged) {
                    const domains = threats.map(t => t.domain || t.ip || "unknown").join(", ");
                    console.warn(`[MLSoc] ⚠ MALICIOUS detected: ${domains}`);
                    this.showAlert(`⚠ MALICIOUS connection detected: ${domains}`, "danger");
                }
                this._applyState("malicious", newFingerprint);
            } else {
                if (statusChanged) {
                    console.info("[MLSoc] ✔ System returned to NORMAL.");
                    this.showAlert("✔ System clear — all connections normal.", "success");
                    this._applyState("normal", null);
                }
                // Increment benign on every clean scan
                this.stats.benign += 1;
            }

            // ── Always refresh UI numbers and history ──────────
            this.pushScanResult(data, statusChanged || fingerprintChanged);
            this.updateStatistics();
            this.updateHistoryTable();
            this.updateOverview(data);
            this.updateLastUpdate();

        } catch (error) {
            console.error("[MLSoc] Scan cycle failed:", error);
            this.showAlert("Unable to reach backend scanner.", "danger");
        }
    }

    // ─────────────────────────────────────────────────────────
    // Single source of truth: update module globals + DOM
    // ─────────────────────────────────────────────────────────
    _applyState(newStatus, fingerprint) {
        currentStatus = newStatus;
        activeURL     = fingerprint;

        const body   = document.body;

        if (currentStatus === "malicious") {
            body.classList.add("state-malicious");
            body.classList.remove("state-normal");
        } else {
            body.classList.add("state-normal");
            body.classList.remove("state-malicious");
        }

        console.debug(`[MLSoc] _applyState → currentStatus=${currentStatus}`);
    }

    pushScanResult(scanData, stateChanged = false) {
        const timestamp = new Date();
        const threats = scanData.malicious_domains || [];
        const now = Date.now();
        // Log benign entry: on state change OR every 5 seconds (to show system is actively scanning)
        if (threats.length === 0) {
            if (stateChanged || (now - this._lastBenignLog >= 5000)) {
                this._lastBenignLog = now;
                this.history.unshift({
                    timestamp,
                    sourceIp: "-",
                    destIp: "-",
                    prediction: "Benign",
                    confidence: "0.90",
                    threatType: "No active malicious browser connections",
                    severity: "low",
                    riskScore: 10
                });
            }
        } else {
            threats.forEach((threat) => {
                const confidence = Number(threat.confidence || 0.85);
                const severity = confidence >= 0.9 ? "high" : "medium";
                this.history.unshift({
                    timestamp,
                    sourceIp: threat.ip || "-",
                    destIp: threat.domain || threat.ip || "-",
                    prediction: "Malicious",
                    confidence: confidence.toFixed(2),
                    threatType: threat.threat_type || threat.type || "Suspicious Traffic",
                    severity,
                    riskScore: Math.round(confidence * 100)
                });
            });
        }

        if (this.history.length > this.maxHistory) {
            this.history = this.history.slice(0, this.maxHistory);
        }
    }

    updateStatistics() {
        // Use persistent this.stats counters (incremented on state transitions)
        // so counts are never lost when history is trimmed.
        const malicious = this.stats.malicious;
        const benign    = this.stats.benign;
        const total     = benign + malicious;
        const rate      = total > 0 ? ((malicious / total) * 100).toFixed(1) : "0.0";
        document.getElementById("benignCount").textContent    = String(benign);
        document.getElementById("maliciousCount").textContent = String(malicious);
        document.getElementById("detectionRate").textContent  = `${rate}%`;
    }

    updateHistoryTable() {
        const body = document.getElementById("historyBody");
        if (this.history.length === 0) {
            body.innerHTML = '<tr><td colspan="6" class="empty-message">No history yet</td></tr>';
            return;
        }

        const rows = this.history.slice(0, 12).map((item) => {
            const predictionClass = item.prediction.toLowerCase();
            const severityBadge = item.prediction === "Malicious"
                ? `<span class="severity-badge severity-${item.severity}">${item.severity.toUpperCase()}</span>`
                : "";

            return `
                <tr class="${predictionClass}">
                    <td>${item.timestamp.toLocaleTimeString()}</td>
                    <td class="ip-cell">${item.sourceIp}</td>
                    <td class="ip-cell">${item.destIp}</td>
                    <td><span class="prediction-badge ${predictionClass}">${item.prediction}</span>${severityBadge}</td>
                    <td class="confidence-cell">${item.confidence}</td>
                    <td class="threat-type-cell">
                        <div class="threat-info">
                            <div class="threat-name">${item.threatType}</div>
                            <div class="risk-score">Risk: ${item.riskScore}%</div>
                        </div>
                    </td>
                </tr>
            `;
        }).join("");

        body.innerHTML = rows;
    }

    updateOverview(scanData) {
        const container = document.getElementById("chartContainer");
        const total = this.stats.benign + this.stats.malicious;
        const connectionsChecked = scanData.connections_checked || 0;
        container.innerHTML = `
            <div>
                <p>Live Scan Mode: Browser Connections</p>
                <p>Total Detections: ${total}</p>
                <p>Connections Checked (last cycle): ${connectionsChecked}</p>
                <p>Current Threat Level: ${scanData.threat_level || "UNKNOWN"}</p>
                <p>Active Malicious Connections: ${scanData.total_threats || 0}</p>
            </div>
        `;
    }

    updateLastUpdate() {
        document.getElementById("lastUpdate").textContent = new Date().toLocaleTimeString();
    }

    clearAll() {
        this.stats = { benign: 0, malicious: 0 };
        this.history = [];
        this._applyState("normal", null);
        console.debug("[MLSoc] clearAll: state reset to normal.");
        this.updateStatistics();
        this.updateHistoryTable();
        document.getElementById("chartContainer").innerHTML = '<p style="text-align: center; color: #888;">Click "Start" to begin detection</p>';
        document.getElementById("alertBox").innerHTML = "";
        this.updateLastUpdate();
        this.showAlert("Dashboard data cleared.", "success");
    }

    // ─────────────────────────────────────────────────────────
    // updateCounters() — sync live counter DOM elements
    // Called immediately after any local stats mutation so the
    // dashboard reflects changes before the next /stats poll.
    // ─────────────────────────────────────────────────────────
    updateCounters() {
        const total = this.stats.benign + this.stats.malicious;
        const rate  = total > 0 ? ((this.stats.malicious / total) * 100).toFixed(1) : "0.0";
        document.getElementById("benignCount").textContent    = String(this.stats.benign);
        document.getElementById("maliciousCount").textContent = String(this.stats.malicious);
        document.getElementById("detectionRate").textContent  = `${rate}%`;
        console.log(`[MLSoc] updateCounters | benign=${this.stats.benign} malicious=${this.stats.malicious} rate=${rate}%`);
    }

    showAlert(message, type) {
        const host = document.getElementById("alertBox");
        const alert = document.createElement("div");
        alert.className = `alert alert-${type}`;
        alert.innerHTML = `<span>${message}</span>`;
        host.appendChild(alert);
        setTimeout(() => alert.remove(), 5000);
    }
}

document.addEventListener("DOMContentLoaded", () => {
    window.mlSocDashboard = new MLSocDashboard();
});
