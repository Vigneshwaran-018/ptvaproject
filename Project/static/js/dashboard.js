/* ═══════════════════════════════════════════════════════════════
   Adaptive SSRF Guardian — Dashboard JavaScript
   Auto-polling, URL tester, risk gauge, timeline chart
   ═══════════════════════════════════════════════════════════════ */

// ── State ──────────────────────────────────────────────────
let currentMode = "protected";
let lastRisk = { score: 0, level: "LOW", factors: {} };

// ── Initialization ─────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
    fetchStatus();
    fetchLogs();
    fetchAlerts();
    fetchSessions();
    fetchTopUrls();
    fetchTimeline();

    // Auto-poll every 3 seconds
    setInterval(() => {
        fetchStatus();
        fetchLogs();
        fetchAlerts();
        fetchSessions();
        fetchTopUrls();
        fetchTimeline();
    }, 3000);

    // Enter key on URL input
    document.getElementById("url-input").addEventListener("keypress", (e) => {
        if (e.key === "Enter") testURL();
    });
});

// ── Mode Toggle ────────────────────────────────────────────
function toggleMode() {
    const newMode = currentMode === "protected" ? "vulnerable" : "protected";
    fetch("/api/mode", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: newMode }),
    })
    .then(r => r.json())
    .then(data => {
        currentMode = data.mode;
        updateModeUI();
    })
    .catch(err => console.error("Mode toggle error:", err));
}

function updateModeUI() {
    const label = document.getElementById("mode-label");
    const btn = document.getElementById("toggle-btn");
    const badge = document.getElementById("tester-mode-badge");

    label.textContent = currentMode.toUpperCase();
    if (currentMode === "vulnerable") {
        label.classList.add("vulnerable");
        btn.classList.add("vulnerable");
        badge.textContent = "VULNERABLE";
        badge.classList.add("vulnerable");
    } else {
        label.classList.remove("vulnerable");
        btn.classList.remove("vulnerable");
        badge.textContent = "PROTECTED";
        badge.classList.remove("vulnerable");
    }
}

// ── URL Tester ─────────────────────────────────────────────
function testURL() {
    const input = document.getElementById("url-input");
    const url = input.value.trim();
    if (!url) return;

    const responseBox = document.getElementById("response-content");
    responseBox.textContent = "Sending request...";
    responseBox.style.color = "var(--text-muted)";

    fetch(`/fetch?url=${encodeURIComponent(url)}`)
        .then(r => r.json())
        .then(data => {
            if (data.status === "blocked") {
                responseBox.style.color = "var(--red)";
                responseBox.textContent =
                    `⛔ BLOCKED\n` +
                    `Reason: ${data.reason}\n` +
                    `Risk Score: ${data.risk?.score || 0}\n` +
                    `Risk Level: ${data.risk?.level || "N/A"}\n` +
                    `Mode: ${data.mode}`;
            } else {
                responseBox.style.color = "var(--green)";
                const respData = data.response_data || "";
                responseBox.textContent =
                    `✅ SUCCESS (${data.status_code}) — ${data.response_time_ms}ms\n` +
                    `Risk Score: ${data.risk?.score || 0} (${data.risk?.level || "N/A"})\n` +
                    `Mode: ${data.mode}\n` +
                    `─────────────────────\n` +
                    respData.substring(0, 1500);
            }

            // Update risk gauge
            if (data.risk) {
                lastRisk = data.risk;
                updateRiskGauge(data.risk);
            }

            // Refresh data
            fetchLogs();
            fetchAlerts();
            fetchSessions();
        })
        .catch(err => {
            responseBox.style.color = "var(--red)";
            responseBox.textContent = `Error: ${err.message}`;
        });
}

function quickTest(url) {
    document.getElementById("url-input").value = url;
    testURL();
}

// ── Risk Gauge ─────────────────────────────────────────────
function updateRiskGauge(risk) {
    const score = risk.score || 0;
    const level = risk.level || "LOW";
    const factors = risk.factors || {};

    const valueEl = document.getElementById("gauge-value");
    const labelEl = document.getElementById("gauge-label");
    const fillEl = document.getElementById("gauge-fill");

    // Animate value
    animateValue(valueEl, parseInt(valueEl.textContent) || 0, score, 600);
    labelEl.textContent = level;

    // Color based on level
    let color;
    switch (level) {
        case "CRITICAL": color = "var(--red)"; break;
        case "HIGH":     color = "var(--orange)"; break;
        case "MEDIUM":   color = "var(--yellow)"; break;
        default:         color = "var(--green)"; break;
    }

    valueEl.style.color = color;
    labelEl.style.color = color;

    // Gauge fill
    const degrees = (score / 100) * 360;
    fillEl.style.background = `conic-gradient(from 180deg, ${color} 0deg, ${color} ${degrees}deg, transparent ${degrees}deg)`;

    // Factor bars
    updateFactorBar("rule", factors.rule);
    updateFactorBar("anomaly", factors.anomaly);
    updateFactorBar("honeypot", factors.honeypot);
    updateFactorBar("session", factors.session);
}

function updateFactorBar(name, factor) {
    if (!factor) return;
    const fillEl = document.getElementById(`factor-${name}`);
    const valEl = document.getElementById(`factor-${name}-val`);
    if (fillEl) fillEl.style.width = `${factor.score}%`;
    if (valEl) valEl.textContent = factor.score;
}

function animateValue(el, start, end, duration) {
    const range = end - start;
    const startTime = performance.now();

    function update(currentTime) {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
        el.textContent = Math.round(start + range * eased);
        if (progress < 1) requestAnimationFrame(update);
    }

    requestAnimationFrame(update);
}

// ── Fetch Status ───────────────────────────────────────────
function fetchStatus() {
    fetch("/api/status")
        .then(r => r.json())
        .then(data => {
            currentMode = data.mode;
            updateModeUI();

            document.getElementById("stat-total-val").textContent = data.total_requests || 0;
            document.getElementById("stat-blocked-val").textContent = data.blocked_requests || 0;
            document.getElementById("stat-alerts-val").textContent = data.total_alerts || 0;
            document.getElementById("stat-honeypot-val").textContent = data.honeypot_hits || 0;
            document.getElementById("stat-banned-val").textContent = data.banned_ips || 0;
        })
        .catch(() => {});
}

// ── Fetch Logs ─────────────────────────────────────────────
function fetchLogs() {
    fetch("/api/logs?limit=50")
        .then(r => r.json())
        .then(logs => {
            document.getElementById("logs-count").textContent = logs.length;
            const tbody = document.getElementById("logs-body");
            tbody.innerHTML = "";

            logs.forEach(log => {
                const tr = document.createElement("tr");
                const levelClass = (log.risk_level || "low").toLowerCase();
                const statusClass = log.blocked ? "blocked" : "allowed";

                tr.innerHTML = `
                    <td style="font-family:var(--mono);font-size:0.72rem;white-space:nowrap">${formatTime(log.timestamp)}</td>
                    <td class="url-cell" title="${escapeHtml(log.url)}">${escapeHtml(log.url)}</td>
                    <td style="font-family:var(--mono);font-size:0.75rem">${log.ip || "-"}</td>
                    <td style="font-family:var(--mono);font-weight:700">${log.risk_score}</td>
                    <td><span class="risk-badge ${levelClass}">${log.risk_level || "N/A"}</span></td>
                    <td><span class="status-badge ${statusClass}">${log.blocked ? "BLOCKED" : "OK"}</span></td>
                `;
                tbody.appendChild(tr);
            });
        })
        .catch(() => {});
}

// ── Fetch Alerts ───────────────────────────────────────────
function fetchAlerts() {
    fetch("/api/alerts?limit=30")
        .then(r => r.json())
        .then(alerts => {
            document.getElementById("alerts-count").textContent = alerts.length;
            const list = document.getElementById("alerts-list");
            list.innerHTML = "";

            if (alerts.length === 0) {
                list.innerHTML = '<p class="empty-state">No alerts yet</p>';
                return;
            }

            alerts.forEach(alert => {
                const sevClass = (alert.severity || "low").toLowerCase();
                const div = document.createElement("div");
                div.className = `alert-item ${sevClass}`;
                div.innerHTML = `
                    <div class="alert-header">
                        <span class="alert-type">
                            <span class="risk-badge ${sevClass}">${alert.severity}</span>
                            ${escapeHtml(alert.type)}
                        </span>
                        <span class="alert-time">${formatTime(alert.timestamp)}</span>
                    </div>
                    <div class="alert-details">${escapeHtml(alert.details || "").substring(0, 200)}</div>
                `;
                list.appendChild(div);
            });
        })
        .catch(() => {});
}

// ── Fetch Sessions ─────────────────────────────────────────
function fetchSessions() {
    fetch("/api/sessions")
        .then(r => r.json())
        .then(sessions => {
            const tbody = document.getElementById("sessions-body");
            tbody.innerHTML = "";

            if (sessions.length === 0) {
                tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No sessions tracked</td></tr>';
                return;
            }

            sessions.forEach(s => {
                const tr = document.createElement("tr");
                const cls = (s.classification || "benign").toLowerCase();
                const banned = s.is_banned ? "Yes" : "No";

                tr.innerHTML = `
                    <td style="font-family:var(--mono);font-size:0.75rem">${s.ip}</td>
                    <td style="font-family:var(--mono);text-align:center">${s.attempt_count}</td>
                    <td style="font-family:var(--mono);text-align:center;color:var(--red)">${s.malicious_count}</td>
                    <td><span class="class-badge ${cls}">${s.classification}</span></td>
                    <td style="color:${s.is_banned ? 'var(--red)' : 'var(--text-muted)'}">${banned}</td>
                    <td><button class="unban-btn" onclick="unbanIP('${s.ip}')" ${!s.is_banned ? 'disabled' : ''}>Unban</button></td>
                `;
                tbody.appendChild(tr);
            });
        })
        .catch(() => {});
}

function unbanIP(ip) {
    fetch("/api/unban", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip }),
    })
    .then(r => r.json())
    .then(() => {
        fetchSessions();
        fetchStatus();
    })
    .catch(err => console.error("Unban error:", err));
}

// ── Fetch Top Attacked URLs ────────────────────────────────
function fetchTopUrls() {
    fetch("/api/top-urls")
        .then(r => r.json())
        .then(urls => {
            const list = document.getElementById("top-urls-list");
            list.innerHTML = "";

            if (urls.length === 0) {
                list.innerHTML = '<p class="empty-state">No attacks recorded yet</p>';
                return;
            }

            urls.forEach(u => {
                const div = document.createElement("div");
                div.className = "top-url-item";
                div.innerHTML = `
                    <span class="top-url-name" title="${escapeHtml(u.url)}">${escapeHtml(u.url)}</span>
                    <span class="top-url-count">${u.hit_count}x</span>
                `;
                list.appendChild(div);
            });
        })
        .catch(() => {});
}

// ── Fetch Timeline + Draw Chart ────────────────────────────
function fetchTimeline() {
    fetch("/api/timeline")
        .then(r => r.json())
        .then(data => drawTimeline(data))
        .catch(() => {});
}

function drawTimeline(data) {
    const canvas = document.getElementById("timeline-chart");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");

    // Set canvas resolution
    const rect = canvas.parentElement.getBoundingClientRect();
    canvas.width = rect.width * 2;
    canvas.height = rect.height * 2;
    ctx.scale(2, 2);

    const w = rect.width;
    const h = rect.height;
    const pad = { top: 20, right: 15, bottom: 30, left: 35 };
    const chartW = w - pad.left - pad.right;
    const chartH = h - pad.top - pad.bottom;

    // Clear
    ctx.clearRect(0, 0, w, h);

    if (!data || data.length === 0) {
        ctx.fillStyle = "#64748b";
        ctx.font = "12px Inter, sans-serif";
        ctx.textAlign = "center";
        ctx.fillText("No attack data yet", w / 2, h / 2);
        return;
    }

    const counts = data.map(d => d.count);
    const maxCount = Math.max(...counts, 1);

    // Grid lines
    ctx.strokeStyle = "rgba(255,255,255,0.05)";
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
        const y = pad.top + (chartH / 4) * i;
        ctx.beginPath();
        ctx.moveTo(pad.left, y);
        ctx.lineTo(w - pad.right, y);
        ctx.stroke();

        ctx.fillStyle = "#64748b";
        ctx.font = "10px 'JetBrains Mono', monospace";
        ctx.textAlign = "right";
        ctx.fillText(Math.round(maxCount * (1 - i / 4)), pad.left - 6, y + 4);
    }

    // Bars
    const barW = Math.max(4, chartW / data.length - 3);
    const gap = (chartW - barW * data.length) / (data.length + 1);

    data.forEach((d, i) => {
        const x = pad.left + gap + i * (barW + gap);
        const barH = (d.count / maxCount) * chartH;
        const y = pad.top + chartH - barH;

        // Gradient bar
        const grad = ctx.createLinearGradient(x, y, x, pad.top + chartH);
        grad.addColorStop(0, "rgba(248,113,113,0.8)");
        grad.addColorStop(1, "rgba(248,113,113,0.2)");
        ctx.fillStyle = grad;

        // Rounded top
        const r = Math.min(barW / 2, 4);
        ctx.beginPath();
        ctx.moveTo(x + r, y);
        ctx.lineTo(x + barW - r, y);
        ctx.quadraticCurveTo(x + barW, y, x + barW, y + r);
        ctx.lineTo(x + barW, pad.top + chartH);
        ctx.lineTo(x, pad.top + chartH);
        ctx.lineTo(x, y + r);
        ctx.quadraticCurveTo(x, y, x + r, y);
        ctx.fill();

        // X-axis label (show every Nth)
        if (data.length <= 15 || i % Math.ceil(data.length / 10) === 0) {
            ctx.fillStyle = "#64748b";
            ctx.font = "9px 'JetBrains Mono', monospace";
            ctx.textAlign = "center";
            const label = d.minute ? d.minute.substring(11, 16) : "";
            ctx.fillText(label, x + barW / 2, pad.top + chartH + 16);
        }
    });
}

// ── Static Analysis ────────────────────────────────────────
function runScan() {
    const btn = document.getElementById("scan-btn");
    const results = document.getElementById("scan-results");
    btn.disabled = true;
    btn.textContent = "Scanning...";
    results.innerHTML = '<p class="empty-state">Scanning project files...</p>';

    fetch("/api/scan", { method: "POST" })
        .then(r => r.json())
        .then(data => {
            btn.disabled = false;
            btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg> Scan Project';

            if (data.findings.length === 0) {
                results.innerHTML = '<p class="empty-state">No SSRF patterns found. Code looks clean!</p>';
                return;
            }

            results.innerHTML = `<p style="color:var(--orange);font-size:0.8rem;margin-bottom:10px">Found ${data.total_findings} potential SSRF pattern(s)</p>`;

            data.findings.forEach(f => {
                const sevClass = (f.severity || "medium").toLowerCase();
                const div = document.createElement("div");
                div.className = `finding-item ${sevClass}`;
                div.innerHTML = `
                    <div class="finding-sev ${sevClass}">${f.severity}<br>L${f.line}</div>
                    <div>
                        <div class="finding-file">${escapeHtml(f.file)}</div>
                        <div class="finding-desc">${escapeHtml(f.description)}</div>
                    </div>
                `;
                results.appendChild(div);
            });
        })
        .catch(err => {
            btn.disabled = false;
            btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg> Scan Project';
            results.innerHTML = `<p class="empty-state" style="color:var(--red)">Scan error: ${err.message}</p>`;
        });
}

// ── Utilities ──────────────────────────────────────────────
function formatTime(isoStr) {
    if (!isoStr) return "-";
    try {
        const d = new Date(isoStr + (isoStr.endsWith("Z") ? "" : "Z"));
        return d.toLocaleTimeString("en-US", { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
    } catch {
        return isoStr.substring(11, 19);
    }
}

function escapeHtml(str) {
    if (!str) return "";
    return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
