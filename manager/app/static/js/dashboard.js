const REFRESH_INTERVAL_MS = 10000;
let refreshTimer = null;

const THREAT_LEVELS = ["none", "low", "medium", "high", "critical"];

const ICONS = {
  shield:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v6c0 5-3.5 8-7 9-3.5-1-7-4-7-9V6l7-3z"/></svg>',
  shieldAlert:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v6c0 5-3.5 8-7 9-3.5-1-7-4-7-9V6l7-3z"/><line x1="12" y1="8" x2="12" y2="12.5"/><circle cx="12" cy="15.5" r="0.7" fill="currentColor"/></svg>',
  server:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><circle cx="7" cy="7" r="0.6" fill="currentColor"/><circle cx="7" cy="17" r="0.6" fill="currentColor"/></svg>',
  activity:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l2-7 4 14 2-7h6"/></svg>',
  bell:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 11a6 6 0 1112 0v3l1.5 2.5h-15L6 14v-3z"/><path d="M10 19a2 2 0 004 0"/></svg>',
  refresh:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 0115-6.7M21 12a9 9 0 01-15 6.7"/><path d="M3 4v5h5M21 20v-5h-5"/></svg>',
  chevron:
    '<svg class="chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 6 15 12 9 18"/></svg>',
  sun:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4 12H2M22 12h-2M5 5l1.5 1.5M18.5 18.5L17 17M5 19l1.5-1.5M18.5 5.5L17 7"/></svg>',
  moon:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.5A8.5 8.5 0 1111.5 3 7 7 0 0021 12.5z"/></svg>',
  user:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 20c0-4 3.6-7 8-7s8 3 8 7"/></svg>',
  brain:
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M9.5 2a2.5 2.5 0 0 1 5 0v.5A2.5 2.5 0 0 1 12 5.5 2.5 2.5 0 0 1 9.5 2.5V2z"/><path d="M12 5.5c-3 0-5.5 2-5.5 5v1c0 1.5.7 2.8 1.7 3.7"/><path d="M12 5.5c3 0 5.5 2 5.5 5v1c0 1.5-.7 2.8-1.7 3.7"/><path d="M8.2 15.2A4 4 0 0 0 12 20a4 4 0 0 0 3.8-4.8"/><path d="M6.5 10.5H4a1 1 0 0 0-1 1v1a1 1 0 0 0 1 1h2.5"/><path d="M17.5 10.5H20a1 1 0 0 1 1 1v1a1 1 0 0 1-1 1h-2.5"/></svg>',
};

function setIcon(id, icon) {
  const el = document.getElementById(id);
  if (el) el.innerHTML = icon;
}

function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = text ?? "";
  return div.innerHTML;
}

function asUtcDate(isoString) {
  if (!isoString) return null;
  const hasOffset = /[zZ]|[+-]\d{2}:\d{2}$/.test(isoString);
  return new Date(hasOffset ? isoString : isoString + "Z");
}

function relativeTime(isoString) {
  const date = asUtcDate(isoString);
  if (!date) return "never";
  const diffSec = Math.round((Date.now() - date.getTime()) / 1000);
  if (diffSec < 5) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.round(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.round(diffSec / 3600)}h ago`;
  return `${Math.round(diffSec / 86400)}d ago`;
}

function threatBadge(level) {
  const safeLevel = level || "none";
  return `<span class="badge badge-${safeLevel}"><span class="dot"></span>${escapeHtml(safeLevel)}</span>`;
}

function statusBadge(status) {
  const ok = status === "sent" || status === "online";
  return `<span class="badge badge-${ok ? "ok" : "fail"}"><span class="dot"></span>${escapeHtml(status)}</span>`;
}

function sourceBadge(isAi) {
  if (isAi) {
    return `<span class="badge badge-ai"><span class="dot"></span>AI</span>`;
  }
  return `<span class="badge badge-rules"><span class="dot"></span>Rules</span>`;
}

function confidenceCell(score) {
  if (score === null || score === undefined) {
    return `<span class="muted">n/a</span>`;
  }
  const pct = Math.round(score * 100);
  return `<div>${score.toFixed(2)}</div><div class="confidence-bar"><div class="confidence-bar-fill" style="width:${pct}%"></div></div>`;
}

async function fetchJSON(url) {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`${url} -> HTTP ${response.status}`);
  }
  return response.json();
}

function skeletonRows(columns, rows = 3) {
  return Array.from({ length: rows })
    .map(() => `<tr>${`<td><span class="skeleton"></span></td>`.repeat(columns)}</tr>`)
    .join("");
}

/* ---------- Renderers ---------- */

function renderSummary(summary) {
  const cards = [
    { icon: ICONS.server, label: "Agents", value: `${summary.agents.online} / ${summary.agents.total} online` },
    {
      icon: ICONS.activity,
      label: "Events",
      value: `${summary.events.total} total &middot; ${summary.events.last_24h} last 24h`,
    },
    {
      icon: ICONS.bell,
      label: "Alerts",
      value: `${summary.alerts.sent} sent &middot; ${summary.alerts.failed} failed`,
    },
  ];

  const simpleCards = cards
    .map(
      (card) => `<div class="card">
        <div class="card-top"><div class="card-icon">${card.icon}</div></div>
        <div class="card-label">${card.label}</div>
        <div class="card-value">${card.value}</div>
      </div>`
    )
    .join("");

  const total = THREAT_LEVELS.reduce((sum, level) => sum + (summary.threat_levels[level] || 0), 0) || 1;
  const segments = THREAT_LEVELS.map((level) => {
    const count = summary.threat_levels[level] || 0;
    const pct = (count / total) * 100;
    return `<div class="threat-bar-seg badge-${level}" style="width:${pct}%" title="${level}: ${count}"></div>`;
  }).join("");
  const legend = THREAT_LEVELS.map(
    (level) =>
      `<span><span class="dot badge-${level}" style="display:inline-block;border-radius:50%;"></span>${level}: ${summary.threat_levels[level] || 0}</span>`
  ).join("");

  const threatCard = `<div class="card card-wide">
    <div class="card-top"><div class="card-icon">${ICONS.shieldAlert}</div></div>
    <div class="card-label">Threat Level Distribution</div>
    <div class="threat-bar">${segments}</div>
    <div class="threat-legend">${legend}</div>
  </div>`;

  document.getElementById("summary-cards").innerHTML = simpleCards + threatCard;
}

function renderAiStatus(status) {
  const dot = document.getElementById("ai-dot");
  const text = document.getElementById("ai-text");
  const panel = document.getElementById("ai-stats-panel");
  const modelHint = document.getElementById("ai-model-hint");
  const statsGrid = document.getElementById("ai-stats-grid");
  const reanalyzeBtn = document.getElementById("btn-reanalyze");

  if (status.status === "configured") {
    dot.className = "dot up";
    text.textContent = "AI Active";
    panel.style.display = "";

    modelHint.textContent = `model: ${status.model}`;

    const aiPct = status.total_analyzed_count > 0
      ? Math.round((status.ai_analyzed_count / status.total_analyzed_count) * 100)
      : 0;

    const pending = status.threats_pending_ai || 0;
    const pendingBadge = pending > 0
      ? `<span class="ai-pending-badge">${pending} pending AI</span>`
      : "";

    statsGrid.innerHTML = `
      <div class="ai-stat">
        <div class="ai-stat-value">${status.ai_analyzed_count}</div>
        <div class="ai-stat-label">AI-Analyzed</div>
      </div>
      <div class="ai-stat">
        <div class="ai-stat-value">${status.rule_based_count}</div>
        <div class="ai-stat-label">Rule-Based Fallback</div>
      </div>
      <div class="ai-stat">
        <div class="ai-stat-value">${status.total_analyzed_count}</div>
        <div class="ai-stat-label">Total Analyzed</div>
      </div>
      <div class="ai-stat ${pending > 0 ? "ai-stat-pending" : ""}">
        <div class="ai-stat-value">${pending}</div>
        <div class="ai-stat-label">Threats Awaiting AI</div>
      </div>
      <div class="ai-stat">
        <div class="ai-stat-value">${aiPct}%</div>
        <div class="ai-stat-label">AI Coverage</div>
      </div>
    `;

    if (reanalyzeBtn) {
      reanalyzeBtn.style.display = pending > 0 ? "" : "none";
    }
  } else {
    dot.className = "dot warn";
    text.textContent = "AI Standby";
    panel.style.display = "none";
  }
}

function renderAgents(agents) {
  const rows = agents
    .map(
      (agent) => `<tr>
        <td class="mono">${escapeHtml(agent.agent_id)}</td>
        <td>${escapeHtml(agent.hostname)}</td>
        <td class="mono muted">${escapeHtml(agent.ip_address) || "&mdash;"}</td>
        <td>${statusBadge(agent.status)}</td>
        <td title="${escapeHtml(agent.last_seen)}">${relativeTime(agent.last_seen)}</td>
      </tr>`
    )
    .join("");
  document.querySelector("#agents-table tbody").innerHTML =
    rows || `<tr><td colspan="5" class="empty-state">No agents seen yet</td></tr>`;
}

function renderThreatFeed(results) {
  const rows = results
    .map((result) => {
      const event = result.event;
      const isAi = result.is_ai_analyzed;
      const summary = result.analysis_summary || "<span class='muted'>No summary</span>";
      const action = result.recommended_action
        ? escapeHtml(result.recommended_action)
        : `<span class="muted">${isAi ? "No action recommended" : "Run rule-based analysis"}</span>`;
      return `<tr class="${isAi ? "ai-row" : ""}">
        <td title="${escapeHtml(result.analyzed_at)}">${relativeTime(result.analyzed_at)}</td>
        <td class="mono">${escapeHtml(event ? event.agent_id : "")}</td>
        <td>${sourceBadge(isAi)}</td>
        <td>${threatBadge(result.threat_level)}</td>
        <td>${confidenceCell(result.confidence_score)}</td>
        <td class="text-cell">${isAi ? escapeHtml(result.analysis_summary) : `<span class="muted">${escapeHtml(result.analysis_summary)}</span>`}</td>
        <td class="text-cell">${action}</td>
      </tr>`;
    })
    .join("");
  document.querySelector("#threat-feed-table tbody").innerHTML =
    rows || `<tr><td colspan="7" class="empty-state">No threats detected yet</td></tr>`;
}

function renderEvents(events) {
  const rows = events
    .map(
      (event) => `<tr class="event-row" data-event-id="${escapeHtml(event.event_id)}">
        <td>${ICONS.chevron}</td>
        <td title="${escapeHtml(event.created_at)}">${relativeTime(event.created_at)}</td>
        <td class="mono">${escapeHtml(event.agent ? event.agent.agent_id : "")}</td>
        <td>${escapeHtml(event.event_type)}</td>
        <td>${threatBadge(event.analysis ? event.analysis.threat_level : null)}</td>
        <td class="message" title="${escapeHtml(event.raw_message)}">${escapeHtml(event.raw_message)}</td>
      </tr>`
    )
    .join("");
  document.querySelector("#events-table tbody").innerHTML =
    rows || `<tr><td colspan="6" class="empty-state">No events</td></tr>`;
  attachEventRowHandlers();
}

function attachEventRowHandlers() {
  document.querySelectorAll("#events-table tr.event-row").forEach((row) => {
    row.addEventListener("click", () => toggleEventDetail(row));
  });
}

async function toggleEventDetail(row) {
  const eventId = row.dataset.eventId;
  const existing = row.nextElementSibling;
  if (existing && existing.classList.contains("event-detail-row")) {
    existing.remove();
    row.classList.remove("expanded");
    return;
  }

  document.querySelectorAll("#events-table tr.event-detail-row").forEach((r) => r.remove());
  document.querySelectorAll("#events-table tr.event-row.expanded").forEach((r) => r.classList.remove("expanded"));

  row.classList.add("expanded");
  const detailRow = document.createElement("tr");
  detailRow.className = "event-detail-row";
  detailRow.innerHTML = `<td colspan="6"><div class="detail-inner"><span class="skeleton" style="width:200px"></span></div></td>`;
  row.after(detailRow);

  try {
    const event = await fetchJSON(`/api/events/${encodeURIComponent(eventId)}`);
    detailRow.querySelector(".detail-inner").innerHTML = renderEventDetail(event);
  } catch (err) {
    detailRow.querySelector(".detail-inner").innerHTML = `Failed to load detail: ${escapeHtml(err.message)}`;
  }
}

function renderEventDetail(event) {
  const analysis = event.analysis;
  const parsed = event.parsed_message || {};
  const isAi = analysis && analysis.is_ai_analyzed;

  const sourceLabel = analysis
    ? (isAi
        ? `<span class="badge badge-ai"><span class="dot"></span>AI</span>`
        : `<span class="badge badge-rules"><span class="dot"></span>Rules</span>`)
    : "&mdash;";

  return `<dl class="detail-grid">
    <div><dt>Threat level</dt><dd>${threatBadge(analysis ? analysis.threat_level : null)}</dd></div>
    <div><dt>Analysis source</dt><dd>${sourceLabel}</dd></div>
    <div><dt>Confidence</dt><dd>${analysis ? confidenceCell(analysis.confidence_score) : "n/a"}</dd></div>
    <div><dt>IP address</dt><dd class="mono">${escapeHtml(parsed.ip_address) || "&mdash;"}</dd></div>
    <div><dt>Process / PID</dt><dd class="mono">${escapeHtml(parsed.process_name) || "&mdash;"} ${parsed.pid ?? ""}</dd></div>
    <div><dt>AI Summary</dt><dd>${isAi ? escapeHtml(analysis.analysis_summary) : (analysis ? `<span class="muted">${escapeHtml(analysis.analysis_summary)}</span>` : "&mdash;")}</dd></div>
    <div><dt>Recommended action</dt><dd>${isAi && analysis.recommended_action ? escapeHtml(analysis.recommended_action) : "<span class='muted'>&mdash;</span>"}</dd></div>
  </dl>`;
}

function renderAlerts(alerts) {
  const rows = alerts
    .map((alert) => {
      const target = alert.event
        ? `${escapeHtml(alert.event.hostname)} <span class="mono muted">(${escapeHtml(alert.event.agent_id)})</span>`
        : "&mdash;";
      return `<tr>
        <td title="${escapeHtml(alert.sent_at)}">${alert.sent_at ? relativeTime(alert.sent_at) : "&mdash;"}</td>
        <td>${target}</td>
        <td class="mono">${escapeHtml(alert.recipient)}</td>
        <td>${escapeHtml(alert.alert_type)}</td>
        <td>${statusBadge(alert.status)}</td>
      </tr>`;
    })
    .join("");
  document.querySelector("#alerts-table tbody").innerHTML =
    rows || `<tr><td colspan="5" class="empty-state">No alerts</td></tr>`;
}

/* ---------- Data orchestration ---------- */

function eventsQuery() {
  const params = new URLSearchParams({ include_analysis: "true", limit: "25" });
  const agentId = document.getElementById("filter-agent-id").value.trim();
  const threatLevel = document.getElementById("filter-threat-level").value;
  if (agentId) params.set("agent_id", agentId);
  if (threatLevel) params.set("threat_level", threatLevel);
  return params.toString();
}

async function refreshHealth() {
  const dot = document.getElementById("health-dot");
  const text = document.getElementById("health-text");
  try {
    const health = await fetchJSON("/health");
    const up = health.status === "ok" && health.database === "ok";
    dot.className = `dot ${up ? "up" : "down"}`;
    text.textContent = up ? "Manager online" : "Manager degraded";
  } catch (err) {
    dot.className = "dot down";
    text.textContent = "Manager unreachable";
  }
}

async function refreshAll() {
  const updatedPill = document.getElementById("updated-pill");
  updatedPill.classList.add("refreshing");
  try {
    const [summary, agents, threats, events, alerts, aiStatus] = await Promise.all([
      fetchJSON("/api/summary"),
      fetchJSON("/api/agents?limit=25"),
      fetchJSON("/api/analysis?threat_detected=true&include_event=true&limit=15"),
      fetchJSON(`/api/events?${eventsQuery()}`),
      fetchJSON("/api/alerts?limit=25"),
      fetchJSON("/api/ai/status"),
      refreshHealth(),
    ]);
    renderSummary(summary);
    renderAiStatus(aiStatus);
    renderAgents(agents.agents);
    renderThreatFeed(threats.analysis_results);
    renderEvents(events.events);
    renderAlerts(alerts.alerts);
    document.getElementById("last-updated").textContent = new Date().toLocaleTimeString();
  } catch (err) {
    document.getElementById("last-updated").textContent = `failed: ${err.message}`;
  } finally {
    updatedPill.classList.remove("refreshing");
  }
}

function scheduleAutoRefresh() {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
  if (document.getElementById("auto-refresh").checked) {
    refreshTimer = setInterval(refreshAll, REFRESH_INTERVAL_MS);
  }
}

/* ---------- Theme ---------- */

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  setIcon("icon-theme", theme === "dark" ? ICONS.sun : ICONS.moon);
  localStorage.setItem("edr-dashboard-theme", theme);
}

function initTheme() {
  const saved = localStorage.getItem("edr-dashboard-theme");
  applyTheme(saved || "dark");
}

/* ---------- Wire up ---------- */

setIcon("icon-shield", ICONS.shield);
setIcon("icon-server", ICONS.server);
setIcon("icon-shield-alert", ICONS.shieldAlert);
setIcon("icon-activity", ICONS.activity);
setIcon("icon-bell", ICONS.bell);
setIcon("icon-refresh", ICONS.refresh);
setIcon("icon-refresh-btn", ICONS.refresh);
setIcon("icon-user", ICONS.user);
setIcon("icon-ai-brain", ICONS.brain);
setIcon("icon-reanalyze", ICONS.refresh);

document.querySelector("#agents-table tbody").innerHTML = skeletonRows(5);
document.querySelector("#threat-feed-table tbody").innerHTML = skeletonRows(7);
document.querySelector("#events-table tbody").innerHTML = skeletonRows(6);
document.querySelector("#alerts-table tbody").innerHTML = skeletonRows(5);

document.getElementById("refresh-now").addEventListener("click", refreshAll);
document.getElementById("apply-event-filters").addEventListener("click", refreshAll);
document.getElementById("clear-event-filters").addEventListener("click", () => {
  document.getElementById("filter-agent-id").value = "";
  document.getElementById("filter-threat-level").value = "";
  refreshAll();
});
document.getElementById("auto-refresh").addEventListener("change", scheduleAutoRefresh);
document.getElementById("theme-toggle").addEventListener("click", () => {
  const current = document.documentElement.getAttribute("data-theme");
  applyTheme(current === "dark" ? "light" : "dark");
});

document.getElementById("btn-reanalyze").addEventListener("click", async () => {
  const btn = document.getElementById("btn-reanalyze");
  const statusEl = document.getElementById("reanalyze-status");
  btn.disabled = true;
  statusEl.textContent = "Running AI analysis…";
  statusEl.className = "reanalyze-status running";
  try {
    const result = await fetch("/api/ai/reanalyze", { method: "POST" });
    const data = await result.json();
    statusEl.textContent = `Done — ${data.upgraded} upgraded, ${data.skipped} skipped, ${data.failed} failed`;
    statusEl.className = "reanalyze-status done";
    await refreshAll();
  } catch (err) {
    statusEl.textContent = `Error: ${escapeHtml(err.message)}`;
    statusEl.className = "reanalyze-status error";
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("btn-clear-data").addEventListener("click", async () => {
  if (!confirm("Permanently delete ALL alerts, analysis results, and events?\n\nThis cannot be undone.")) return;
  const btn = document.getElementById("btn-clear-data");
  btn.disabled = true;
  btn.textContent = "Clearing…";
  try {
    const res = await fetch("/api/clear-data", { method: "POST" });
    const data = await res.json();
    if (data.status === "ok") {
      await refreshAll();
    } else {
      alert("Clear failed: " + (data.message || "unknown error"));
    }
  } catch (err) {
    alert("Clear failed: " + err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "Clear Data";
  }
});

initTheme();
refreshAll();
scheduleAutoRefresh();
