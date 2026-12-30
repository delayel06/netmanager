// NetManager local SPA controller — zero external dependencies, strict Bearer token auth.

import { formatBytes, renderHorizontalBars, renderTimelineSvg } from "/static/js/charts.js";

const state = {
  token: "",
  hours: 24,
  activeView: "overview",
  selectedAppId: null,
  selectedDomainId: null,
  status: null,
  apps: [],
  domains: [],
};

// --- Bootstrap per-session bearer token (never leave token in URL bar) ---

function bootstrapToken() {
  const hash = window.location.hash || "";
  const match = hash.match(/token=([^&]+)/);
  if (match && match[1]) {
    state.token = decodeURIComponent(match[1]);
    sessionStorage.setItem("nm_session_token", state.token);
    history.replaceState(null, "", window.location.pathname);
    return;
  }
  const stored = sessionStorage.getItem("nm_session_token");
  if (stored) {
    state.token = stored;
  }
}

function showAuthGate(msg = "") {
  const gate = document.getElementById("auth-gate");
  const err = document.getElementById("auth-error");
  gate.classList.remove("hidden");
  if (msg) {
    err.textContent = msg;
    err.classList.remove("hidden");
  } else {
    err.classList.add("hidden");
  }
}

function hideAuthGate() {
  document.getElementById("auth-gate").classList.add("hidden");
}

async function api(path, options = {}) {
  const headers = {
    "Authorization": `Bearer ${state.token}`,
    ...(options.body ? { "Content-Type": "application/json" } : {}),
    ...(options.headers || {}),
  };
  const resp = await fetch(path, { ...options, headers });
  if (resp.status === 401) {
    showAuthGate("Session token expired or invalid. Restart via start.ps1 or paste the current session token.");
    throw new Error("Unauthorized");
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data.detail || `Request failed (${resp.status})`);
  }
  return data;
}

let toastTimer = null;
function showToast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 3500);
}

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtTime(epoch) {
  if (!epoch) return "—";
  return new Date(epoch * 1000).toLocaleString([], {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

// --- Navigation ---

const VIEW_TITLES = {
  overview: "Executive Overview",
  apps: "Application Breakdown",
  domains: "Domain Breakdown",
  hygiene: "Controls & Hygiene",
};

function switchView(view) {
  state.activeView = view;
  document.getElementById("view-title").textContent = VIEW_TITLES[view] || "NetManager";
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === view);
  });
  document.querySelectorAll(".view").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `view-${view}`);
  });
  refreshActiveView();
}

// --- Status Bar ---

async function loadStatus() {
  const data = await api("/api/status");
  state.status = data;

  document.getElementById("status-bind").textContent = data.bind;

  const capEl = document.getElementById("status-capture");
  const mode = data.capture.mode;
  if (mode === "windivert") {
    capEl.textContent = "WinDivert";
    capEl.className = "status-pill ok";
  } else if (mode === "psutil_fallback") {
    capEl.textContent = "Degraded";
    capEl.className = "status-pill warn";
  } else {
    capEl.textContent = mode;
    capEl.className = "status-pill";
  }
  document.getElementById("status-note").textContent = data.capture.status_note || "";

  const deepEl = document.getElementById("status-deep");
  if (data.deep_inspection.running) {
    deepEl.textContent = "Active";
    deepEl.className = "status-pill deep";
  } else {
    deepEl.textContent = "Off (Passive)";
    deepEl.className = "status-pill";
  }

  const ollamaBtn = document.getElementById("btn-ollama-briefing");
  ollamaBtn.classList.toggle("hidden", !data.settings.ollama_enabled);
}

// --- View 1: Executive Overview ---

async function loadOverview() {
  const data = await api(`/api/overview?hours=${state.hours}`);
  const t = data.totals;

  document.getElementById("digest-headline").textContent = data.headline;
  document.getElementById("kpi-bytes-out").textContent = formatBytes(t.bytes_out);
  document.getElementById("kpi-bytes-in").textContent = `${formatBytes(t.bytes_in)} inbound`;
  document.getElementById("kpi-apps").textContent = String(t.active_apps);
  document.getElementById("kpi-conns").textContent = `${t.conn_count} connections`;
  document.getElementById("kpi-domains").textContent = String(t.unique_domains);
  document.getElementById("kpi-mode-split").textContent =
    t.deep_buckets > 0 ? `${t.deep_buckets} deep / ${t.passive_buckets} passive` : "Passive mode";
  document.getElementById("kpi-idle").textContent = formatBytes(t.idle_bytes_out);
  document.getElementById("kpi-alerts").textContent = String(t.unacknowledged_alerts);

  document.getElementById("nav-apps-count").textContent = String(t.active_apps);
  document.getElementById("nav-domains-count").textContent = String(t.unique_domains);
  const badge = document.getElementById("nav-alert-badge");
  badge.textContent = String(t.unacknowledged_alerts);
  badge.classList.toggle("hidden", t.unacknowledged_alerts === 0);

  renderHorizontalBars(document.getElementById("chart-top-volume"), data.top_apps_by_volume, {
    valueKey: "bytes_out",
    labelKey: "exe_name",
    formatValue: formatBytes,
    onClick: (item) => openAppDetail(item.id),
  });

  renderHorizontalBars(document.getElementById("chart-top-domains"), data.top_apps_by_domains, {
    valueKey: "unique_domains",
    labelKey: "exe_name",
    formatValue: (v) => `${v} dom`,
    altColor: true,
    onClick: (item) => openAppDetail(item.id),
  });

  renderTimelineSvg(document.getElementById("chart-timeline"), data.timeline);
  renderTagMap(document.getElementById("categories-panel"), data.categories, "No classified payload categories yet.", false);
  renderTagMap(document.getElementById("sensitive-panel"), data.sensitive_tags, "No sensitive data tags triggered in this window.", true);
  renderAlerts(data.alerts || []);

  document.getElementById("last-updated").textContent = `Updated ${new Date().toLocaleTimeString()}`;
}

function renderTagMap(container, mapObj, emptyText, isSensitive) {
  container.innerHTML = "";
  const entries = Object.entries(mapObj || {});
  if (entries.length === 0) {
    container.innerHTML = `<span class="muted small">${esc(emptyText)}</span>`;
    return;
  }
  for (const [k, count] of entries) {
    const el = document.createElement("span");
    el.className = `pill ${isSensitive ? "pill-sensitive" : ""}`;
    el.innerHTML = `<span>${esc(k)}</span><strong class="mono">${count}</strong>`;
    container.appendChild(el);
  }
}

function renderAlerts(alerts) {
  const container = document.getElementById("alerts-feed");
  container.innerHTML = "";
  if (!alerts.length) {
    container.innerHTML = `<div class="muted small" style="padding:12px 0">All clear — no unacknowledged anomalies or sensitive-data alerts.</div>`;
    return;
  }
  for (const al of alerts) {
    const card = document.createElement("div");
    card.className = `alert-item sev-${al.severity}`;
    const samples = (al.details && al.details.masked_samples) || [];
    const sampleHtml = samples.length
      ? `<div class="alert-evidence">Masked evidence: ${samples.map((s) => `${esc(s.tag)} (${esc(s.preview)})`).join(" · ")}</div>`
      : "";
    card.innerHTML = `
      <div>
        <div class="alert-title-row">
          <span class="badge badge-${esc(al.severity)}">${esc(al.severity.toUpperCase())}</span>
          <span class="badge badge-neutral">${esc(al.alert_type)}</span>
          <span class="alert-title">${esc(al.title)}</span>
          <span class="muted small">${fmtTime(al.created_at)}</span>
        </div>
        <p class="alert-summary">${esc(al.summary)}</p>
        ${sampleHtml}
      </div>
      <div class="alert-actions">
        ${al.app_id && al.domain_id ? `<button class="btn btn-sm btn-good" data-act="trust">Mark Expected</button>` : ""}
        <button class="btn btn-sm btn-ghost" data-act="ack">Dismiss</button>
      </div>
    `;
    const trustBtn = card.querySelector('[data-act="trust"]');
    if (trustBtn) {
      trustBtn.addEventListener("click", async () => {
        await api("/api/trust", {
          method: "POST",
          body: JSON.stringify({ app_id: al.app_id, domain_id: al.domain_id, trust_status: "expected" }),
        });
        showToast(`Marked ${al.exe_name} → ${al.domain} as Known / Expected`);
        await loadOverview();
      });
    }
    card.querySelector('[data-act="ack"]').addEventListener("click", async () => {
      await api(`/api/alerts/${al.id}/ack`, { method: "POST" });
      await loadOverview();
    });
    container.appendChild(card);
  }
}

// --- View 2: App-Centric Breakdown ---

async function loadApps() {
  const search = document.getElementById("apps-search").value || "";
  const data = await api(`/api/apps?hours=${state.hours}&search=${encodeURIComponent(search)}`);
  state.apps = data.apps || [];
  const list = document.getElementById("apps-list");
  list.innerHTML = "";
  if (!state.apps.length) {
    list.innerHTML = `<div class="muted small" style="padding:18px 0">No matching applications in this window.</div>`;
    return;
  }
  for (const app of state.apps) {
    const row = document.createElement("div");
    row.className = `entity-row ${state.selectedAppId === app.id ? "selected" : ""}`;
    const sensCount = Object.keys(app.sensitive_tags || {}).length;
    row.innerHTML = `
      <div class="entity-row-top">
        <span class="entity-name">${esc(app.exe_name)}</span>
        <span class="entity-metric">${formatBytes(app.bytes_out)}</span>
      </div>
      <div class="entity-sub">
        <span>${app.unique_domains} domain(s) · ${app.conn_count} conns</span>
        ${sensCount ? `<span class="badge badge-high">${sensCount} sensitive</span>` : ""}
      </div>
    `;
    row.addEventListener("click", () => selectApp(app.id));
    list.appendChild(row);
  }
}

function openAppDetail(appId) {
  state.selectedAppId = appId;
  switchView("apps");
  selectApp(appId);
}

async function selectApp(appId) {
  state.selectedAppId = appId;
  document.querySelectorAll("#apps-list .entity-row").forEach((el, idx) => {
    el.classList.toggle("selected", state.apps[idx] && state.apps[idx].id === appId);
  });
  const detail = await api(`/api/apps/${appId}?hours=${state.hours}`);
  const app = detail.app;
  const s = detail.summary;
  const target = document.getElementById("app-detail-content");
  target.className = "";

  const domainCards = (detail.domains || []).map((d) => {
    const cats = Object.entries(d.categories || {}).map(([k, v]) => `<span class="pill">${esc(k)} <strong class="mono">${v}</strong></span>`).join("");
    const sens = Object.entries(d.sensitive_tags || {}).map(([k, v]) => `<span class="pill pill-sensitive">${esc(k)} <strong class="mono">${v}</strong></span>`).join("");
    const keys = (d.schema_keys || []).length
      ? `<div class="keys-wrap">${d.schema_keys.map((k) => `<span class="pill-key">${esc(k)}</span>`).join("")}</div>`
      : "";
    const endpoints = (d.sample_endpoints || []).length
      ? `<div class="muted small mono" style="margin-top:6px">Endpoints: ${d.sample_endpoints.slice(0, 6).map(esc).join(" · ")}</div>`
      : "";
    const trustBadge = d.trust_status === "expected"
      ? `<span class="badge badge-good">Known / Expected</span>`
      : `<span class="badge badge-neutral">${esc(d.trust_status)}</span>`;
    const modeBadge = d.inspection_modes.includes("deep")
      ? `<span class="badge badge-info">Deep Inspected</span>`
      : `<span class="badge badge-neutral">Passive / Encrypted</span>`;
    return `
      <div class="detail-card">
        <div class="detail-card-head">
          <div>
            <strong class="mono">${esc(d.domain)}</strong>
            ${modeBadge} ${trustBadge}
          </div>
          <div style="display:flex;gap:6px;align-items:center">
            <span class="mono small">${formatBytes(d.bytes_out)} out · ${d.conn_count} conns</span>
            <button class="btn btn-sm ${d.trust_status === "expected" ? "btn-ghost" : "btn-good"}"
              data-trust-app="${app.id}" data-trust-dom="${d.domain_id}" data-next="${d.trust_status === "expected" ? "unreviewed" : "expected"}">
              ${d.trust_status === "expected" ? "Unmark" : "Mark Expected"}
            </button>
            <button class="btn btn-sm btn-ghost" data-bypass-dom="${esc(d.domain)}" title="Add to Deep Mode cert-pinning bypass list">Bypass MITM</button>
          </div>
        </div>
        <div class="tag-section">${cats}${sens}</div>
        ${endpoints}
        ${keys}
      </div>
    `;
  }).join("");

  target.innerHTML = `
    <div class="panel-header">
      <div>
        <h2>${esc(app.exe_name)}</h2>
        <div class="muted small mono">${esc(app.exe_path)}</div>
        ${app.parent_exe_name ? `<div class="muted small">Parent: ${esc(app.parent_exe_name)} · First seen: ${fmtTime(app.first_seen_at)}</div>` : ""}
      </div>
      <div style="text-align:right">
        <div class="mono" style="font-size:16px;color:var(--accent)">${formatBytes(s.bytes_out)} out</div>
        <div class="muted small">${s.unique_domains} domains · ${s.conn_count} connections</div>
      </div>
    </div>
    <div class="divider"></div>
    ${domainCards || `<div class="muted small">No domains contacted in this time window.</div>`}
  `;

  target.querySelectorAll("[data-trust-app]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api("/api/trust", {
        method: "POST",
        body: JSON.stringify({
          app_id: Number(btn.dataset.trustApp),
          domain_id: Number(btn.dataset.trustDom),
          trust_status: btn.dataset.next,
        }),
      });
      showToast("Updated pair trust status");
      await selectApp(appId);
    });
  });

  target.querySelectorAll("[data-bypass-dom]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api("/api/deep/bypass/add-domain", {
        method: "POST",
        body: JSON.stringify({ domain: btn.dataset.bypassDom }),
      });
      showToast(`Added ${btn.dataset.bypassDom} to Deep Mode bypass list`);
    });
  });
}

// --- View 3: Domain-Centric Breakdown ---

async function loadDomains() {
  const search = document.getElementById("domains-search").value || "";
  const data = await api(`/api/domains?hours=${state.hours}&search=${encodeURIComponent(search)}`);
  state.domains = data.domains || [];
  const list = document.getElementById("domains-list");
  list.innerHTML = "";
  if (!state.domains.length) {
    list.innerHTML = `<div class="muted small" style="padding:18px 0">No matching domains in this window.</div>`;
    return;
  }
  for (const dom of state.domains) {
    const row = document.createElement("div");
    row.className = `entity-row ${state.selectedDomainId === dom.id ? "selected" : ""}`;
    const isDeep = (dom.inspection_modes || []).includes("deep");
    row.innerHTML = `
      <div class="entity-row-top">
        <span class="entity-name mono">${esc(dom.domain)}</span>
        <span class="entity-metric">${formatBytes(dom.bytes_out)}</span>
      </div>
      <div class="entity-sub">
        <span>${dom.app_count} app(s) · ${dom.conn_count} conns</span>
        <span class="badge ${isDeep ? "badge-info" : "badge-neutral"}">${isDeep ? "Inspected" : "Encrypted/Passive"}</span>
      </div>
    `;
    row.addEventListener("click", () => selectDomain(dom.id));
    list.appendChild(row);
  }
}

async function selectDomain(domainId) {
  state.selectedDomainId = domainId;
  document.querySelectorAll("#domains-list .entity-row").forEach((el, idx) => {
    el.classList.toggle("selected", state.domains[idx] && state.domains[idx].id === domainId);
  });
  const detail = await api(`/api/domains/${domainId}?hours=${state.hours}`);
  const dom = detail.domain;
  const s = detail.summary;
  const target = document.getElementById("domain-detail-content");
  target.className = "";

  const isDeep = (s.inspection_modes || []).includes("deep");
  const appCards = (detail.apps || []).map((a) => {
    const cats = Object.entries(a.categories || {}).map(([k, v]) => `<span class="pill">${esc(k)} <strong class="mono">${v}</strong></span>`).join("");
    const sens = Object.entries(a.sensitive_tags || {}).map(([k, v]) => `<span class="pill pill-sensitive">${esc(k)} <strong class="mono">${v}</strong></span>`).join("");
    const keys = (a.schema_keys || []).length
      ? `<div class="keys-wrap">${a.schema_keys.map((k) => `<span class="pill-key">${esc(k)}</span>`).join("")}</div>`
      : "";
    return `
      <div class="detail-card">
        <div class="detail-card-head">
          <div>
            <strong>${esc(a.exe_name)}</strong>
            <span class="muted small mono">${esc(a.exe_path)}</span>
          </div>
          <span class="mono small">${formatBytes(a.bytes_out)} out · ${a.conn_count} conns</span>
        </div>
        <div class="tag-section">${cats}${sens}</div>
        ${keys}
      </div>
    `;
  }).join("");

  target.innerHTML = `
    <div class="panel-header">
      <div>
        <h2 class="mono">${esc(dom.domain)}</h2>
        <div class="muted small">
          Inspection: <span class="badge ${isDeep ? "badge-info" : "badge-neutral"}">${isDeep ? "Deep Inspected" : "Encrypted-Only / Passive"}</span>
          · First seen: ${fmtTime(dom.first_seen_at)}
        </div>
      </div>
      <div style="text-align:right">
        <div class="mono" style="font-size:16px;color:var(--accent)">${formatBytes(s.bytes_out)} out</div>
        <div class="muted small">${s.app_count} local app(s) · ${s.conn_count} connections</div>
      </div>
    </div>
    <div class="divider"></div>
    ${appCards || `<div class="muted small">No local applications contacted this domain in this window.</div>`}
  `;
}

// --- View 4: Controls & Hygiene ---

async function loadHygiene() {
  await loadStatus();
  const [bypassData, trustData] = await Promise.all([
    api("/api/deep/bypass"),
    api("/api/trust"),
  ]);

  const deep = state.status.deep_inspection;
  const ca = deep.ca || {};
  const toggleBtn = document.getElementById("btn-deep-toggle");
  toggleBtn.textContent = deep.running ? "Disable Deep Mode" : "Enable Deep Mode";
  toggleBtn.className = `btn ${deep.running ? "btn-danger" : "btn-primary"}`;

  document.getElementById("deep-status-details").innerHTML = `
    <div class="kv-row"><span class="muted">Proxy Status</span><span class="mono">${deep.running ? "Running on " + esc(deep.listen_address) : "Stopped"}</span></div>
    <div class="kv-row"><span class="muted">mitmproxy Installed</span><span>${ca.mitmproxy_installed ? "Yes" : "No (install requirements-deep.txt)"}</span></div>
    <div class="kv-row"><span class="muted">Local Root CA Generated</span><span>${ca.ca_generated ? "Yes (data\\ca)" : "Not yet"}</span></div>
    <div class="kv-row"><span class="muted">CA Trusted (CurrentUser\\Root)</span><span>${ca.ca_trusted_current_user ? "Yes" : "No"}</span></div>
    ${deep.last_error ? `<div class="error-text">${esc(deep.last_error)}</div>` : ""}
  `;

  document.getElementById("bypass-textarea").value = (bypassData.patterns || []).join("\n");

  const cfg = state.status.settings;
  document.getElementById("set-retention").value = cfg.retention_days;
  document.getElementById("set-idle").value = cfg.idle_threshold_seconds;
  document.getElementById("set-spike-mult").value = cfg.upload_spike_multiplier;
  document.getElementById("set-spike-mb").value = Math.max(1, Math.round(cfg.upload_spike_min_bytes / (1024 * 1024)));
  document.getElementById("set-ollama-enabled").checked = Boolean(cfg.ollama_enabled);
  document.getElementById("set-ollama-url").value = cfg.ollama_url || "http://127.0.0.1:11434";
  document.getElementById("set-ollama-model").value = cfg.ollama_model || "llama3.2";

  const trustedContainer = document.getElementById("trusted-list");
  trustedContainer.innerHTML = "";
  const pairs = trustData.pairs || [];
  if (!pairs.length) {
    trustedContainer.innerHTML = `<div class="muted small">No app-domain pairs marked as Known/Expected yet. Mark trusted pairs from Attention Needed or App Breakdown.</div>`;
    return;
  }
  for (const p of pairs) {
    const row = document.createElement("div");
    row.className = "trusted-row";
    row.innerHTML = `
      <div>
        <strong>${esc(p.exe_name)}</strong> → <span class="mono">${esc(p.domain)}</span>
        <span class="badge ${p.trust_status === "expected" ? "badge-good" : "badge-warn"}">${esc(p.trust_status)}</span>
        <span class="muted small">(${formatBytes(p.total_bytes_out)} total)</span>
      </div>
      <button class="btn btn-sm btn-ghost">Reset</button>
    `;
    row.querySelector("button").addEventListener("click", async () => {
      await api("/api/trust", {
        method: "POST",
        body: JSON.stringify({ app_id: p.app_id, domain_id: p.domain_id, trust_status: "unreviewed" }),
      });
      showToast("Reset pair to unreviewed");
      await loadHygiene();
    });
    trustedContainer.appendChild(row);
  }
}

// --- Reports & Local Ollama ---

async function openReportModal() {
  const data = await api(`/api/reports/digest?hours=${state.hours}`);
  document.getElementById("report-preview").textContent = data.markdown;
  document.getElementById("report-saved-path").textContent = "";
  document.getElementById("report-modal").classList.remove("hidden");
}

async function exportReport(format) {
  const data = await api("/api/reports/export", {
    method: "POST",
    body: JSON.stringify({ format, hours: state.hours, save_to_disk: true }),
  });
  document.getElementById("report-saved-path").textContent = data.saved_path ? `Saved: ${data.saved_path}` : "";
  const blobText = typeof data.content === "string" ? data.content : JSON.stringify(data.content, null, 2);
  const blob = new Blob([blobText], { type: format === "markdown" ? "text/markdown" : "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `netmanager_digest.${format === "markdown" ? "md" : "json"}`;
  a.click();
  URL.revokeObjectURL(url);
  showToast(`Exported ${format.toUpperCase()} report locally`);
}

async function runOllamaBriefing() {
  const box = document.getElementById("ollama-output");
  box.textContent = "Querying local Ollama (127.0.0.1) with aggregated metadata only…";
  box.classList.remove("hidden");
  try {
    const res = await api("/api/reports/ollama-briefing", {
      method: "POST",
      body: JSON.stringify({ hours: state.hours }),
    });
    box.textContent = `[Local Ollama · ${res.model}]\n\n${res.briefing}`;
  } catch (err) {
    box.textContent = `Local Ollama briefing unavailable: ${err.message}`;
  }
}

// --- Refresh Coordinator & Event Binding ---

async function refreshActiveView() {
  try {
    await loadStatus();
    if (state.activeView === "overview") await loadOverview();
    else if (state.activeView === "apps") await loadApps();
    else if (state.activeView === "domains") await loadDomains();
    else if (state.activeView === "hygiene") await loadHygiene();
  } catch (err) {
    if (err.message !== "Unauthorized") showToast(err.message);
  }
}

function wireEvents() {
  document.getElementById("auth-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    state.token = document.getElementById("token-input").value.trim();
    sessionStorage.setItem("nm_session_token", state.token);
    try {
      await loadStatus();
      hideAuthGate();
      await refreshActiveView();
    } catch {
      showAuthGate("Invalid session bearer token.");
    }
  });

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.hours = Number(btn.dataset.hours);
      document.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
      refreshActiveView();
    });
  });

  document.getElementById("btn-refresh").addEventListener("click", refreshActiveView);
  document.getElementById("btn-open-report").addEventListener("click", openReportModal);
  document.getElementById("btn-close-report").addEventListener("click", () => {
    document.getElementById("report-modal").classList.add("hidden");
  });
  document.getElementById("btn-export-md").addEventListener("click", () => exportReport("markdown"));
  document.getElementById("btn-export-json").addEventListener("click", () => exportReport("json"));
  document.getElementById("btn-ollama-briefing").addEventListener("click", runOllamaBriefing);

  document.getElementById("btn-ack-all").addEventListener("click", async () => {
    await api("/api/alerts/ack-all", { method: "POST" });
    showToast("Dismissed all open attention items");
    await loadOverview();
  });

  document.getElementById("apps-search").addEventListener("input", loadApps);
  document.getElementById("domains-search").addEventListener("input", loadDomains);

  document.getElementById("btn-deep-toggle").addEventListener("click", async () => {
    const running = Boolean(state.status?.deep_inspection?.running);
    try {
      const res = await api("/api/deep/toggle", {
        method: "POST",
        body: JSON.stringify({ enabled: !running, configure_system_proxy: true }),
      });
      showToast(res.message);
      await loadHygiene();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("btn-save-bypass").addEventListener("click", async () => {
    const lines = document.getElementById("bypass-textarea").value.split("\n");
    try {
      const res = await api("/api/deep/bypass", {
        method: "POST",
        body: JSON.stringify({ patterns: lines }),
      });
      showToast(res.note || `Saved ${res.patterns.length} bypass patterns`);
      await loadHygiene();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      retention_days: Number(document.getElementById("set-retention").value),
      idle_threshold_seconds: Number(document.getElementById("set-idle").value),
      upload_spike_multiplier: Number(document.getElementById("set-spike-mult").value),
      upload_spike_min_bytes: Number(document.getElementById("set-spike-mb").value) * 1024 * 1024,
      ollama_enabled: document.getElementById("set-ollama-enabled").checked,
      ollama_url: document.getElementById("set-ollama-url").value.trim(),
      ollama_model: document.getElementById("set-ollama-model").value.trim(),
    };
    try {
      await api("/api/settings", { method: "POST", body: JSON.stringify(payload) });
      showToast("Saved local settings");
      await loadStatus();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("btn-purge").addEventListener("click", async () => {
    if (!window.confirm("Permanently purge all locally recorded traffic rollups, apps, domains, baselines, and alerts?")) {
      return;
    }
    await api("/api/purge", { method: "POST", body: JSON.stringify({ confirm: true }) });
    state.selectedAppId = null;
    state.selectedDomainId = null;
    showToast("All local traffic data purged");
    await refreshActiveView();
  });
}

// --- Init ---

bootstrapToken();
wireEvents();
if (!state.token) {
  showAuthGate();
} else {
  refreshActiveView();
  setInterval(() => {
    if (document.visibilityState === "visible" && state.activeView === "overview") {
      loadOverview().catch(() => {});
    }
  }, 15000);
}
