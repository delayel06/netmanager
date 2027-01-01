// NetManager local SPA controller — calm plain-English UX, auto-discovered Local AI, strict Bearer auth.

import { formatBytes, renderHorizontalBars, renderTimelineSvg } from "/static/js/charts.js";
import { MindMapController, renderHeatmapSvg, renderSankeySvg } from "/static/js/visual_map.js";

const state = {
  token: "",
  hours: 24,
  watchMode: false,
  checkpointMarkedAt: null,
  activeView: "overview",
  appMetric: "volume",
  overviewData: null,
  selectedAppId: null,
  selectedDomainId: null,
  selectedBrowserId: null,
  status: null,
  apps: [],
  domains: [],
  browsers: [],
  aiDiscovery: null,
  mapSubview: "mindmap",
  mapData: null,
  mindMap: null,
};

const VIEW_META = {
  overview: {
    title: "Summary",
    subtitle: "Installed apps only — browsers (like Brave) stay separate so your summary stays clean.",
  },
  map: {
    title: "Visual Map",
    subtitle: "Interactive Mind Map grouped by root company, Outbound Flow Sankey, and Activity Heatmap.",
  },
  apps: {
    title: "Apps",
    subtitle: "Installed programs that contacted the internet (browsers excluded).",
  },
  domains: {
    title: "Domains",
    subtitle: "External endpoints contacted by installed apps (browsers excluded).",
  },
  browsers: {
    title: "Browsers",
    subtitle: "Separate space for Brave and other web browsers — logging is off by default.",
  },
  hygiene: {
    title: "Protection & AI",
    subtitle: "Configure local AI briefings, opt-in Deep Scan, alert thresholds, and trusted pairs.",
  },
};

const ALERT_TYPE_LABELS = {
  new_app: "First-time app",
  new_app_domain: "New destination",
  idle_traffic: "Sent while away",
  upload_spike: "Upload spike",
  sensitive_data: "Sensitive field",
};

// --- Per-session Bearer Token ---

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
  if (stored) state.token = stored;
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
    Authorization: `Bearer ${state.token}`,
    ...(options.body ? { "Content-Type": "application/json" } : {}),
    ...(options.headers || {}),
  };
  const resp = await fetch(path, { ...options, headers });
  if (resp.status === 401) {
    showAuthGate("Session token expired or missing. Double-click Launch_NetManager.bat or paste data\\runtime\\session.token.");
    throw new Error("Unauthorized");
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.detail || `Request failed (${resp.status})`);
  return data;
}

let toastTimer = null;
function showToast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 3600);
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

function timeQuery() {
  return state.watchMode ? `hours=${state.hours}&checkpoint=true` : `hours=${state.hours}`;
}

function updateCheckpointChrome() {
  const bar = document.getElementById("checkpoint-bar");
  const btn = document.getElementById("btn-watch-now");
  const lbl = document.getElementById("checkpoint-label");

  if (state.watchMode && state.checkpointMarkedAt) {
    const tStr = new Date(state.checkpointMarkedAt * 1000).toLocaleTimeString([], {
      hour: "2-digit", minute: "2-digit", second: "2-digit",
    });
    lbl.textContent = `Watching activity since ${tStr}`;
    bar.classList.remove("hidden");
    btn.classList.add("btn-watch-active");
    btn.textContent = `Watching (${tStr})`;
    document.querySelectorAll("[data-hours]").forEach((b) => b.classList.remove("active"));
  } else {
    bar.classList.add("hidden");
    btn.classList.remove("btn-watch-active");
    btn.textContent = "Watch from now";
    document.querySelectorAll("[data-hours]").forEach((b) => {
      b.classList.toggle("active", Number(b.dataset.hours) === state.hours);
    });
  }
}

async function markWatchFromNow() {
  const res = await api("/api/checkpoint/mark", { method: "POST" });
  state.watchMode = true;
  state.checkpointMarkedAt = res.marked_at;
  updateCheckpointChrome();
  showToast("Now showing only apps that send data from this moment forward");
  await refreshActiveView();
}

async function exitWatchMode() {
  state.watchMode = false;
  state.checkpointMarkedAt = null;
  await api("/api/checkpoint/clear", { method: "POST" }).catch(() => {});
  updateCheckpointChrome();
  await refreshActiveView();
}

// --- Navigation ---

function switchView(view) {
  state.activeView = view;
  document.body.classList.toggle("wide-workspace", view === "map");
  const meta = VIEW_META[view] || VIEW_META.overview;
  document.getElementById("view-title").textContent = meta.title;
  document.getElementById("view-subtitle").textContent = meta.subtitle;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === view);
  });
  document.querySelectorAll(".view").forEach((sec) => {
    sec.classList.toggle("active", sec.id === `view-${view}`);
  });
  refreshActiveView();
}

// --- Live Status & Local AI Auto-Discovery ---

async function loadStatus() {
  const data = await api("/api/status");
  state.status = data;

  document.getElementById("status-bind").textContent = data.bind;
  document.getElementById("strip-bind").textContent = data.bind;

  const capEl = document.getElementById("status-capture");
  const mode = data.capture.mode;
  const stripMode = document.getElementById("strip-mode");
  if (mode === "windivert") {
    capEl.textContent = "Passive (Full)";
    capEl.className = "meta-val ok";
    stripMode.textContent = data.deep_inspection.running
      ? "Deep Scan Active (127.0.0.1:8899)"
      : "Passive Mode (Safe · No CA)";
  } else if (mode === "psutil_fallback") {
    capEl.textContent = "Basic (No Admin)";
    capEl.className = "meta-val warn";
    stripMode.textContent = "Basic Mode — use Launch_NetManager.bat for full domain & volume capture";
  } else {
    capEl.textContent = mode;
    capEl.className = "meta-val";
    stripMode.textContent = `Capture: ${mode}`;
  }
  document.getElementById("status-note").textContent = data.capture.status_note || "";

  const deepEl = document.getElementById("status-deep");
  if (data.deep_inspection.running) {
    deepEl.textContent = "On (127.0.0.1:8899)";
    deepEl.className = "meta-val deep";
  } else {
    deepEl.textContent = "Off (Safe)";
    deepEl.className = "meta-val";
  }

  const navBrowsers = document.getElementById("nav-browsers-state");
  if (navBrowsers) {
    navBrowsers.textContent = data.settings?.log_browsers ? "On" : "Off";
  }

  // Restore active checkpoint across browser refreshes
  if (data.checkpoint && data.checkpoint.active && !state.watchMode && state.checkpointMarkedAt === null) {
    state.watchMode = true;
    state.checkpointMarkedAt = data.checkpoint.marked_at;
  } else if (data.checkpoint && !data.checkpoint.active && state.watchMode) {
    state.watchMode = false;
    state.checkpointMarkedAt = null;
  }
  updateCheckpointChrome();

  updateAiStatusChrome();
}

function updateAiStatusChrome() {
  const cfg = state.status?.settings || {};
  const enabled = Boolean(cfg.ollama_enabled);
  const pill = document.getElementById("ai-pill-state");
  const stripAi = document.getElementById("strip-ai");
  const select = document.getElementById("overview-ai-model");
  const btnRun = document.getElementById("btn-ollama-briefing");

  if (!enabled) {
    pill.textContent = "Off by default";
    pill.className = "tag-pill";
    stripAi.textContent = "Local AI: Off";
    select.classList.add("hidden");
    btnRun.textContent = "Turn on Local AI";
    return;
  }

  const disc = state.aiDiscovery;
  const activeModel = select.value || cfg.ollama_model || disc?.recommended_model || "";
  if (disc && disc.online) {
    const count = (disc.models || []).length;
    pill.textContent = `Ready · ${count} local model${count === 1 ? "" : "s"}`;
    pill.className = "tag-pill tag-good";
    stripAi.textContent = `Local AI: ${activeModel || "Ready"}`;
    if (count > 0) select.classList.remove("hidden");
  } else if (disc && !disc.online) {
    pill.textContent = "Server offline";
    pill.className = "tag-pill tag-warn";
    stripAi.textContent = "Local AI: Offline";
  } else {
    pill.textContent = "Enabled";
    pill.className = "tag-pill tag-accent";
    stripAi.textContent = `Local AI: ${activeModel || "Enabled"}`;
  }
  btnRun.textContent = "Write AI Briefing";
}

async function discoverLocalModels(customUrl = null, quiet = false) {
  const qs = customUrl ? `?url=${encodeURIComponent(customUrl)}` : "";
  try {
    const disc = await api(`/api/ai/models${qs}`);
    state.aiDiscovery = disc;
    populateModelSelects(disc);
    updateAiStatusChrome();

    const statusBox = document.getElementById("ai-discovery-status");
    if (statusBox) {
      if (disc.online) {
        const count = (disc.models || []).length;
        const label = disc.backend === "ollama" ? "Ollama" : "Local OpenAI-compatible server";
        statusBox.className = "status-callout ok";
        statusBox.textContent = count
          ? `Connected to ${label} at ${disc.url} — found ${count} model(s). Recommended: ${disc.recommended_model || disc.models[0].name}.`
          : `Connected to ${label} at ${disc.url}, but no models are loaded yet.`;
      } else {
        statusBox.className = "status-callout warn";
        statusBox.textContent = disc.error || `No local AI server detected at ${disc.url}.`;
      }
    }
    if (!quiet && disc.online) showToast(`Detected ${(disc.models || []).length} local AI model(s)`);
    return disc;
  } catch (err) {
    if (!quiet) showToast(err.message);
    return null;
  }
}

function populateModelSelects(disc) {
  const models = disc?.models || [];
  const configured = state.status?.settings?.ollama_model || "";
  const recommended = disc?.recommended_model || "";

  for (const id of ["overview-ai-model", "set-ollama-model-select"]) {
    const sel = document.getElementById(id);
    if (!sel) continue;
    sel.innerHTML = "";
    if (!models.length) {
      const opt = document.createElement("option");
      opt.value = configured;
      opt.textContent = configured ? `${configured} (manual)` : "No local models detected";
      sel.appendChild(opt);
      continue;
    }
    for (const m of models) {
      const opt = document.createElement("option");
      opt.value = m.name;
      const metaParts = [];
      if (m.parameter_size) metaParts.push(m.parameter_size);
      if (m.size_gb) metaParts.push(`${m.size_gb} GB`);
      if (m.recommended) metaParts.push("Recommended");
      opt.textContent = metaParts.length ? `${m.name} (${metaParts.join(" · ")})` : m.name;
      sel.appendChild(opt);
    }
    if (models.some((m) => m.name === configured)) {
      sel.value = configured;
    } else if (recommended) {
      sel.value = recommended;
    }
  }
}

// --- View 1: Summary ---

async function loadOverview() {
  const data = await api(`/api/overview?${timeQuery()}`);
  state.overviewData = data;
  const t = data.totals;

  document.getElementById("digest-headline").textContent = data.headline;
  document.getElementById("kpi-bytes-out").textContent = formatBytes(t.bytes_out);
  document.getElementById("kpi-bytes-in").textContent = `${formatBytes(t.bytes_in)} received`;
  document.getElementById("kpi-apps").textContent = String(t.active_apps);
  document.getElementById("kpi-conns").textContent = `${t.conn_count} connections`;
  document.getElementById("kpi-domains").textContent = String(t.unique_domains);
  document.getElementById("kpi-mode-split").textContent =
    t.deep_buckets > 0 ? "Includes Deep Scan data" : "Passive mode";
  document.getElementById("kpi-idle").textContent = formatBytes(t.idle_bytes_out);
  document.getElementById("kpi-alerts").textContent =
    t.unacknowledged_alerts === 0
      ? "All clear"
      : `${t.unacknowledged_alerts} item${t.unacknowledged_alerts === 1 ? "" : "s"} need review`;

  document.getElementById("nav-apps-count").textContent = String(t.active_apps);
  document.getElementById("nav-domains-count").textContent = String(t.unique_domains);
  const badge = document.getElementById("nav-alert-badge");
  badge.textContent = String(t.unacknowledged_alerts);
  badge.classList.toggle("hidden", t.unacknowledged_alerts === 0);

  renderTopAppsChart();
  renderTimelineSvg(document.getElementById("chart-timeline"), data.timeline);
  renderTagMap(document.getElementById("categories-panel"), data.categories, "No classified traffic in this window yet.", false);
  renderTagMap(document.getElementById("sensitive-panel"), data.sensitive_tags, "No sensitive data signals detected.", true);
  renderAlerts(data.alerts || []);

  document.getElementById("last-updated").textContent = `Updated ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })}`;
}

function renderTopAppsChart() {
  const data = state.overviewData;
  if (!data) return;
  const container = document.getElementById("chart-top-apps");
  if (state.appMetric === "domains") {
    renderHorizontalBars(container, data.top_apps_by_domains, {
      valueKey: "unique_domains",
      labelKey: "exe_name",
      formatValue: (v) => `${v} site${v === 1 ? "" : "s"}`,
      onClick: (item) => openAppDetail(item.id),
    });
  } else {
    renderHorizontalBars(container, data.top_apps_by_volume, {
      valueKey: "bytes_out",
      labelKey: "exe_name",
      formatValue: formatBytes,
      onClick: (item) => openAppDetail(item.id),
    });
  }
}

function renderTagMap(container, mapObj, emptyText, isSensitive) {
  container.innerHTML = "";
  const entries = Object.entries(mapObj || {});
  if (!entries.length) {
    container.innerHTML = `<span class="meta">${esc(emptyText)}</span>`;
    return;
  }
  for (const [k, count] of entries) {
    const el = document.createElement("span");
    el.className = `tag-pill ${isSensitive ? "tag-danger" : ""}`;
    el.innerHTML = `<span>${esc(k)}</span><span class="tabular">${count}</span>`;
    container.appendChild(el);
  }
}

function renderAlerts(alerts) {
  const container = document.getElementById("alerts-feed");
  container.innerHTML = "";
  if (!alerts.length) {
    container.innerHTML = `<div class="hairline-row"><span class="strip-item meta"><span class="dot dot-good"></span> Nothing unusual — no open alerts in this window.</span></div>`;
    return;
  }
  for (const al of alerts) {
    const row = document.createElement("div");
    row.className = "hairline-row";
    const dotClass = al.severity === "high" ? "dot-high" : al.severity === "medium" ? "dot-warn" : "dot-info";
    const typeLabel = ALERT_TYPE_LABELS[al.alert_type] || al.alert_type;
    const samples = (al.details && al.details.masked_samples) || [];
    const sampleHtml = samples.length
      ? `<div class="alert-evidence">Masked signal: ${samples.map((s) => `${esc(s.tag)} (${esc(s.preview)})`).join(" · ")}</div>`
      : "";
    row.innerHTML = `
      <div class="alert-body">
        <div class="alert-head">
          <span class="dot ${dotClass}" aria-hidden="true"></span>
          <span class="alert-title">${esc(al.title)}</span>
          <span class="tag-pill">${esc(typeLabel)}</span>
          <span class="meta tabular">${fmtTime(al.created_at)}</span>
        </div>
        <p class="alert-desc">${esc(al.summary)}</p>
        ${sampleHtml}
      </div>
      <div class="inline-actions">
        ${al.app_id && al.domain_id ? `<button class="btn btn-xs btn-good" data-act="trust">Mark expected</button>` : ""}
        <button class="btn btn-xs btn-secondary" data-act="ack">Dismiss</button>
      </div>
    `;
    const trustBtn = row.querySelector('[data-act="trust"]');
    if (trustBtn) {
      trustBtn.addEventListener("click", async () => {
        await api("/api/trust", {
          method: "POST",
          body: JSON.stringify({ app_id: al.app_id, domain_id: al.domain_id, trust_status: "expected" }),
        });
        showToast(`Marked ${al.exe_name} → ${al.domain} as expected`);
        await loadOverview();
      });
    }
    row.querySelector('[data-act="ack"]').addEventListener("click", async () => {
      await api(`/api/alerts/${al.id}/ack`, { method: "POST" });
      await loadOverview();
    });
    container.appendChild(row);
  }
}

// --- View 1B: Visual Map (Mind Map + Sankey + Heatmap) ---

function ensureMindMap() {
  if (!state.mindMap) {
    state.mindMap = new MindMapController(document.getElementById("mindmap-canvas"), {
      onSelectNode: renderMapInspector,
    });
  }
  return state.mindMap;
}

function switchMapSubview(subview) {
  state.mapSubview = subview;
  document.querySelectorAll("[data-map-subview]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.mapSubview === subview);
  });
  document.getElementById("map-stage-mindmap").classList.toggle("hidden", subview !== "mindmap");
  document.getElementById("map-stage-sankey").classList.toggle("hidden", subview !== "sankey");
  document.getElementById("map-stage-heatmap").classList.toggle("hidden", subview !== "heatmap");
  document.getElementById("map-lenses-group").classList.toggle("hidden", subview !== "mindmap");
  document.getElementById("map-canvas-actions").classList.toggle("hidden", subview !== "mindmap");

  if (state.mapData) {
    renderCurrentMapSubview();
  }
}

function renderCurrentMapSubview() {
  if (!state.mapData) return;
  if (state.mapSubview === "mindmap") {
    ensureMindMap().setData(state.mapData, { isWatchMode: state.watchMode });
  } else if (state.mapSubview === "sankey") {
    renderSankeySvg(document.getElementById("sankey-container"), state.mapData.sankey);
  } else if (state.mapSubview === "heatmap") {
    renderHeatmapSvg(document.getElementById("heatmap-container"), state.mapData.heatmap, {
      onClickApp: (appId) => openAppDetail(appId),
    });
  }
}

async function loadVisualMap() {
  const data = await api(`/api/map?${timeQuery()}`);
  state.mapData = data;
  const sharedCount = data.summary?.shared_companies || 0;
  const navShared = document.getElementById("nav-shared-count");
  if (navShared) navShared.textContent = sharedCount ? `${sharedCount} shared` : "";
  renderCurrentMapSubview();
}

function renderMapInspector(node, linkedEdges, { expanded = false } = {}) {
  const box = document.getElementById("map-inspector-body");
  if (!node) {
    box.className = "empty-state";
    box.textContent =
      "Click any app or company node on the map to focus its connections, inspect subdomains and JSON field names, or mark pairs as expected.";
    return;
  }
  box.className = "";

  if (node.kind === "hub") {
    box.innerHTML = `
      <h3 class="section-title">Your PC</h3>
      <p class="meta">Center of your local outbound network map.</p>
      <div class="rule"></div>
      <div class="kv-table">
        <div class="kv-row"><span class="meta">Visible apps</span><span class="tabular">${node.app_count}</span></div>
        <div class="kv-row"><span class="meta">Root companies</span><span class="tabular">${node.company_count}</span></div>
        <div class="kv-row"><span class="meta">Total sent out</span><span class="tabular">${formatBytes(node.bytes_out)}</span></div>
      </div>
    `;
    return;
  }

  if (node.kind === "subdomain") {
    box.innerHTML = `
      <h3 class="section-title mono">${esc(node.label)}</h3>
      <p class="meta">Subdomain leaf node</p>
      <div class="rule"></div>
      <div class="kv-table">
        <div class="kv-row"><span class="meta">Data sent</span><span class="tabular">${formatBytes(node.bytes_out)}</span></div>
        <div class="kv-row"><span class="meta">Connections</span><span class="tabular">${node.conn_count}</span></div>
        <div class="kv-row"><span class="meta">Used by</span><span>${(node.apps || []).map(esc).join(", ")}</span></div>
      </div>
    `;
    return;
  }

  if (node.kind === "app") {
    const appEdges = linkedEdges
      .filter((e) => e.kind === "app-company")
      .sort((a, b) => b.bytes_out - a.bytes_out);
    const cats = Object.entries(node.categories || {})
      .map(([k, v]) => `<span class="tag-pill">${esc(k)} <span class="tabular">${v}</span></span>`)
      .join("");
    const sens = Object.entries(node.sensitive_tags || {})
      .map(([k, v]) => `<span class="tag-pill tag-danger">${esc(k)} <span class="tabular">${v}</span></span>`)
      .join("");

    const rows = appEdges.map((e) => {
      const firstSub = (e.subdomains || [])[0];
      const trustBtn = firstSub
        ? `<button class="btn btn-xs ${e.trust_status === "expected" ? "btn-secondary" : "btn-good"}"
             data-map-trust-app="${node.app_id}" data-map-trust-dom="${firstSub.domain_id}"
             data-map-trust-next="${e.trust_status === "expected" ? "unreviewed" : "expected"}">
             ${e.trust_status === "expected" ? "Unmark" : "Expected"}
           </button>`
        : "";
      const keysHtml = (e.schema_keys || []).length
        ? `<div class="chip-group">${e.schema_keys.slice(0, 10).map((k) => `<span class="key-chip">${esc(k)}</span>`).join("")}</div>`
        : "";
      return `
        <div class="detail-section-row">
          <div class="detail-row-head">
            <strong class="mono">${esc(e.company)}</strong>
            <div class="inline-actions">
              <span class="meta tabular">${formatBytes(e.bytes_out)}</span>
              ${trustBtn}
            </div>
          </div>
          <div class="meta">${(e.subdomains || []).length} subdomain(s) · ${e.conn_count} conns</div>
          ${keysHtml}
        </div>
      `;
    }).join("");

    box.innerHTML = `
      <div class="section-head">
        <div>
          <h3 class="section-title">${esc(node.label)}</h3>
          <div class="meta mono">${esc(node.exe_path || "")}</div>
          ${node.parent_exe_name ? `<div class="meta">Parent: ${esc(node.parent_exe_name)}</div>` : ""}
        </div>
        <button class="btn btn-xs btn-secondary" id="btn-map-open-app">Full view</button>
      </div>
      <div class="kv-table">
        <div class="kv-row"><span class="meta">Sent out</span><span class="tabular">${formatBytes(node.bytes_out)}</span></div>
        <div class="kv-row"><span class="meta">Sent while away</span><span class="tabular">${formatBytes(node.idle_bytes_out)}</span></div>
        <div class="kv-row"><span class="meta">Companies contacted</span><span class="tabular">${appEdges.length}</span></div>
      </div>
      <div class="chip-group">${cats}${sens}</div>
      <div class="rule"></div>
      <div class="meta" style="margin-bottom:8px">Connected root companies</div>
      ${rows || `<div class="meta">No visible connections.</div>`}
    `;

    const openBtn = box.querySelector("#btn-map-open-app");
    if (openBtn) openBtn.addEventListener("click", () => openAppDetail(node.app_id));
    wireMapTrustButtons(box);
    return;
  }

  if (node.kind === "company") {
    const compEdges = linkedEdges
      .filter((e) => e.kind === "app-company")
      .sort((a, b) => b.bytes_out - a.bytes_out);
    const hasMultiSubs = (node.subdomains || []).length > 1;
    const subRows = (node.subdomains || []).slice(0, 15).map((s) => `
      <div class="detail-section-row">
        <div class="detail-row-head">
          <span class="mono" style="font-size:12px">${esc(s.domain)}</span>
          <span class="meta tabular">${formatBytes(s.bytes_out)}</span>
        </div>
        <div class="meta">${(s.apps || []).map(esc).join(", ")} · ${s.conn_count} conns</div>
      </div>
    `).join("");

    const appRows = compEdges.map((e) => {
      const firstSub = (e.subdomains || [])[0];
      const trustBtn = firstSub
        ? `<button class="btn btn-xs ${e.trust_status === "expected" ? "btn-secondary" : "btn-good"}"
             data-map-trust-app="${e.app_id}" data-map-trust-dom="${firstSub.domain_id}"
             data-map-trust-next="${e.trust_status === "expected" ? "unreviewed" : "expected"}">
             ${e.trust_status === "expected" ? "Unmark" : "Expected"}
           </button>`
        : "";
      return `
        <div class="kv-row" style="align-items:center">
          <span>${esc(e.exe_name)}</span>
          <span class="inline-actions">
            <span class="meta tabular">${formatBytes(e.bytes_out)}</span>
            ${trustBtn}
          </span>
        </div>
      `;
    }).join("");

    box.innerHTML = `
      <div class="section-head">
        <div>
          <h3 class="section-title mono">${esc(node.label)}</h3>
          <div class="meta">${node.shared ? `Shared tracker · ${node.app_count} apps` : `${node.app_count} app`} · ${(node.inspection_modes || []).includes("deep") ? "Deep scanned" : "Encrypted / passive"}</div>
        </div>
      </div>
      ${hasMultiSubs ? `<div style="margin-bottom:12px"><button id="btn-map-expand-subs" class="btn btn-xs btn-primary">${expanded ? "Collapse subdomains on map" : `Expand ${node.subdomains.length} subdomains on map`}</button></div>` : ""}
      <div class="meta" style="margin-bottom:6px">Apps talking to ${esc(node.label)}</div>
      <div class="kv-table">${appRows}</div>
      <div class="rule"></div>
      <div class="meta" style="margin-bottom:6px">Subdomains (${(node.subdomains || []).length})</div>
      ${subRows || `<div class="meta">None</div>`}
    `;

    const expBtn = box.querySelector("#btn-map-expand-subs");
    if (expBtn) {
      expBtn.addEventListener("click", () => {
        ensureMindMap().toggleExpandCompany(node.id);
      });
    }
    wireMapTrustButtons(box);
  }
}

function wireMapTrustButtons(container) {
  container.querySelectorAll("[data-map-trust-app]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api("/api/trust", {
        method: "POST",
        body: JSON.stringify({
          app_id: Number(btn.dataset.mapTrustApp),
          domain_id: Number(btn.dataset.mapTrustDom),
          trust_status: btn.dataset.mapTrustNext,
        }),
      });
      showToast("Updated pair trust status");
      await loadVisualMap();
    });
  });
}

// --- View 2: Apps ---

async function loadApps() {
  const search = document.getElementById("apps-search").value || "";
  const data = await api(`/api/apps?${timeQuery()}&search=${encodeURIComponent(search)}`);
  state.apps = data.apps || [];
  const list = document.getElementById("apps-list");
  list.innerHTML = "";
  if (!state.apps.length) {
    list.innerHTML = `<div class="meta" style="padding:16px 0">No matching applications in this time range.</div>`;
    return;
  }
  for (const app of state.apps) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `list-item ${state.selectedAppId === app.id ? "selected" : ""}`;
    const sensCount = Object.keys(app.sensitive_tags || {}).length;
    btn.innerHTML = `
      <div class="list-item-top">
        <span class="list-item-name">${esc(app.exe_name)}</span>
        <span class="list-item-metric">${formatBytes(app.bytes_out)}</span>
      </div>
      <div class="list-item-sub">
        <span class="tabular">${app.unique_domains} domain${app.unique_domains === 1 ? "" : "s"} · ${app.conn_count} conn${app.conn_count === 1 ? "" : "s"}</span>
        ${sensCount ? `<span class="tag-pill tag-danger">${sensCount} sensitive</span>` : ""}
      </div>
    `;
    btn.addEventListener("click", () => selectApp(app.id));
    list.appendChild(btn);
  }
}

function openAppDetail(appId) {
  state.selectedAppId = appId;
  switchView("apps");
  selectApp(appId);
}

async function selectApp(appId) {
  state.selectedAppId = appId;
  document.querySelectorAll("#apps-list .list-item").forEach((el, idx) => {
    el.classList.toggle("selected", state.apps[idx] && state.apps[idx].id === appId);
  });
  const detail = await api(`/api/apps/${appId}?${timeQuery()}`);
  const app = detail.app;
  const s = detail.summary;
  const target = document.getElementById("app-detail-content");
  target.className = "";

  const domainRows = (detail.domains || []).map((d) => {
    const cats = Object.entries(d.categories || {}).map(([k, v]) => `<span class="tag-pill">${esc(k)} <span class="tabular">${v}</span></span>`).join("");
    const sens = Object.entries(d.sensitive_tags || {}).map(([k, v]) => `<span class="tag-pill tag-danger">${esc(k)} <span class="tabular">${v}</span></span>`).join("");
    const keys = (d.schema_keys || []).length
      ? `<div class="chip-group">${d.schema_keys.map((k) => `<span class="key-chip">${esc(k)}</span>`).join("")}</div>`
      : "";
    const endpoints = (d.sample_endpoints || []).length
      ? `<div class="meta mono" style="margin-top:8px">Paths: ${d.sample_endpoints.slice(0, 6).map(esc).join(" · ")}</div>`
      : "";
    const trustTag = d.trust_status === "expected"
      ? `<span class="tag-pill tag-good">Expected</span>`
      : `<span class="tag-pill">New</span>`;
    const modeTag = d.inspection_modes.includes("deep")
      ? `<span class="tag-pill tag-accent">Deep scanned</span>`
      : `<span class="tag-pill">Encrypted / passive</span>`;
    return `
      <div class="detail-section-row">
        <div class="detail-row-head">
          <div class="inline-actions">
            <strong class="mono">${esc(d.domain)}</strong>
            ${modeTag} ${trustTag}
          </div>
          <div class="inline-actions">
            <span class="meta tabular">${formatBytes(d.bytes_out)} sent · ${d.conn_count} conns</span>
            <button class="btn btn-xs ${d.trust_status === "expected" ? "btn-secondary" : "btn-good"}"
              data-trust-app="${app.id}" data-trust-dom="${d.domain_id}" data-next="${d.trust_status === "expected" ? "unreviewed" : "expected"}">
              ${d.trust_status === "expected" ? "Unmark" : "Mark expected"}
            </button>
            <button class="btn btn-xs btn-secondary" data-bypass-dom="${esc(d.domain)}" title="Skip this domain in Deep Scan Mode">Skip in Deep Scan</button>
          </div>
        </div>
        <div class="chip-group">${cats}${sens}</div>
        ${endpoints}
        ${keys}
      </div>
    `;
  }).join("");

  target.innerHTML = `
    <div class="section-head">
      <div>
        <h2 class="section-title">${esc(app.exe_name)}</h2>
        <div class="meta mono">${esc(app.exe_path)}</div>
        <div class="meta tabular">${app.parent_exe_name ? `Started by ${esc(app.parent_exe_name)} · ` : ""}First seen ${fmtTime(app.first_seen_at)}</div>
      </div>
      <div style="text-align:end">
        <div class="ledger-value tabular">${formatBytes(s.bytes_out)}</div>
        <div class="meta tabular">${s.unique_domains} domains · ${s.conn_count} connections</div>
      </div>
    </div>
    <div class="rule"></div>
    ${domainRows || `<div class="meta">No outbound domains recorded in this time window.</div>`}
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
      showToast("Updated trusted pair status");
      await selectApp(appId);
    });
  });

  target.querySelectorAll("[data-bypass-dom]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api("/api/deep/bypass/add-domain", {
        method: "POST",
        body: JSON.stringify({ domain: btn.dataset.bypassDom }),
      });
      showToast(`Added ${btn.dataset.bypassDom} to Deep Scan skip list`);
    });
  });
}

// --- View 3: Domains ---

async function loadDomains() {
  const search = document.getElementById("domains-search").value || "";
  const data = await api(`/api/domains?${timeQuery()}&search=${encodeURIComponent(search)}`);
  state.domains = data.domains || [];
  const list = document.getElementById("domains-list");
  list.innerHTML = "";
  if (!state.domains.length) {
    list.innerHTML = `<div class="meta" style="padding:16px 0">No matching domains in this time range.</div>`;
    return;
  }
  for (const dom of state.domains) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `list-item ${state.selectedDomainId === dom.id ? "selected" : ""}`;
    const isDeep = (dom.inspection_modes || []).includes("deep");
    btn.innerHTML = `
      <div class="list-item-top">
        <span class="list-item-name mono">${esc(dom.domain)}</span>
        <span class="list-item-metric">${formatBytes(dom.bytes_out)}</span>
      </div>
      <div class="list-item-sub">
        <span class="tabular">${dom.app_count} app${dom.app_count === 1 ? "" : "s"} · ${dom.conn_count} conn${dom.conn_count === 1 ? "" : "s"}</span>
        <span class="tag-pill ${isDeep ? "tag-accent" : ""}">${isDeep ? "Deep scanned" : "Encrypted"}</span>
      </div>
    `;
    btn.addEventListener("click", () => selectDomain(dom.id));
    list.appendChild(btn);
  }
}

async function selectDomain(domainId) {
  state.selectedDomainId = domainId;
  document.querySelectorAll("#domains-list .list-item").forEach((el, idx) => {
    el.classList.toggle("selected", state.domains[idx] && state.domains[idx].id === domainId);
  });
  const detail = await api(`/api/domains/${domainId}?${timeQuery()}`);
  const dom = detail.domain;
  const s = detail.summary;
  const target = document.getElementById("domain-detail-content");
  target.className = "";

  const isDeep = (s.inspection_modes || []).includes("deep");
  const appRows = (detail.apps || []).map((a) => {
    const cats = Object.entries(a.categories || {}).map(([k, v]) => `<span class="tag-pill">${esc(k)} <span class="tabular">${v}</span></span>`).join("");
    const sens = Object.entries(a.sensitive_tags || {}).map(([k, v]) => `<span class="tag-pill tag-danger">${esc(k)} <span class="tabular">${v}</span></span>`).join("");
    const keys = (a.schema_keys || []).length
      ? `<div class="chip-group">${a.schema_keys.map((k) => `<span class="key-chip">${esc(k)}</span>`).join("")}</div>`
      : "";
    return `
      <div class="detail-section-row">
        <div class="detail-row-head">
          <div>
            <strong>${esc(a.exe_name)}</strong>
            <div class="meta mono">${esc(a.exe_path)}</div>
          </div>
          <span class="meta tabular">${formatBytes(a.bytes_out)} sent · ${a.conn_count} conns</span>
        </div>
        <div class="chip-group">${cats}${sens}</div>
        ${keys}
      </div>
    `;
  }).join("");

  target.innerHTML = `
    <div class="section-head">
      <div>
        <h2 class="section-title mono">${esc(dom.domain)}</h2>
        <div class="meta tabular">
          ${isDeep ? "Deep scanned" : "Encrypted-only (Passive)"} · First seen ${fmtTime(dom.first_seen_at)}
        </div>
      </div>
      <div style="text-align:end">
        <div class="ledger-value tabular">${formatBytes(s.bytes_out)}</div>
        <div class="meta tabular">${s.app_count} local app${s.app_count === 1 ? "" : "s"} · ${s.conn_count} connections</div>
      </div>
    </div>
    <div class="rule"></div>
    ${appRows || `<div class="meta">No local apps contacted this domain in this time window.</div>`}
  `;
}

// --- View 3B: Browsers (Separate Tab, Off by Default) ---

async function loadBrowsers() {
  const cfg = state.status?.settings || {};
  const loggingOn = Boolean(cfg.log_browsers);
  const pill = document.getElementById("browsers-logging-pill");
  const toggleBtn = document.getElementById("btn-toggle-browsers");
  pill.textContent = loggingOn ? "Logging ON (isolated here)" : "Not logged (Off)";
  pill.className = `tag-pill ${loggingOn ? "tag-accent" : ""}`;
  toggleBtn.textContent = loggingOn ? "Stop logging browsers" : "Enable browser logging";
  toggleBtn.className = `btn ${loggingOn ? "btn-secondary" : "btn-primary"}`;

  const exes = Array.isArray(cfg.browser_exes) ? cfg.browser_exes : [];
  document.getElementById("browser-exes-input").value = exes.join(", ");

  const data = await api(`/api/apps?${timeQuery()}&scope=browsers`);
  state.browsers = data.apps || [];
  const list = document.getElementById("browsers-list");
  list.innerHTML = "";
  if (!state.browsers.length) {
    list.innerHTML = `<div class="meta" style="padding:16px 0">${
      loggingOn
        ? "No browser activity recorded in this time range yet."
        : "No browser traffic logged. Brave and other browsers are ignored."
    }</div>`;
    document.getElementById("browser-detail-content").className = "empty-state";
    document.getElementById("browser-detail-content").textContent = loggingOn
      ? "Browse a page to see isolated browser activity here."
      : "Browser logging is off. Brave traffic is not being recorded.";
    return;
  }

  for (const app of state.browsers) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `list-item ${state.selectedBrowserId === app.id ? "selected" : ""}`;
    btn.innerHTML = `
      <div class="list-item-top">
        <span class="list-item-name">${esc(app.exe_name)}</span>
        <span class="list-item-metric">${formatBytes(app.bytes_out)}</span>
      </div>
      <div class="list-item-sub">
        <span class="tabular">${app.unique_domains} domain${app.unique_domains === 1 ? "" : "s"} · ${app.conn_count} conn${app.conn_count === 1 ? "" : "s"}</span>
      </div>
    `;
    btn.addEventListener("click", () => selectBrowser(app.id));
    list.appendChild(btn);
  }
}

async function selectBrowser(appId) {
  state.selectedBrowserId = appId;
  document.querySelectorAll("#browsers-list .list-item").forEach((el, idx) => {
    el.classList.toggle("selected", state.browsers[idx] && state.browsers[idx].id === appId);
  });
  const detail = await api(`/api/apps/${appId}?${timeQuery()}`);
  const app = detail.app;
  const s = detail.summary;
  const target = document.getElementById("browser-detail-content");
  target.className = "";

  const domainRows = (detail.domains || []).slice(0, 60).map((d) => `
    <div class="detail-section-row">
      <div class="detail-row-head">
        <strong class="mono">${esc(d.domain)}</strong>
        <span class="meta tabular">${formatBytes(d.bytes_out)} sent · ${d.conn_count} conns</span>
      </div>
    </div>
  `).join("");

  target.innerHTML = `
    <div class="section-head">
      <div>
        <h2 class="section-title">${esc(app.exe_name)}</h2>
        <div class="meta mono">${esc(app.exe_path)}</div>
      </div>
      <div style="text-align:end">
        <div class="ledger-value tabular">${formatBytes(s.bytes_out)}</div>
        <div class="meta tabular">${s.unique_domains} domains · ${s.conn_count} connections</div>
      </div>
    </div>
    <div class="rule"></div>
    ${domainRows || `<div class="meta">No domains in this window.</div>`}
  `;
}

// --- View 4: Protection & AI ---

async function loadHygiene() {
  await loadStatus();
  const [bypassData, trustData] = await Promise.all([
    api("/api/deep/bypass"),
    api("/api/trust"),
  ]);

  const deep = state.status.deep_inspection;
  const ca = deep.ca || {};
  const toggleBtn = document.getElementById("btn-deep-toggle");
  toggleBtn.textContent = deep.running ? "Disable Deep Scan" : "Enable Deep Scan";
  toggleBtn.className = `btn ${deep.running ? "btn-danger" : "btn-primary"}`;

  document.getElementById("deep-status-details").innerHTML = `
    <div class="kv-row"><span class="meta">Proxy status</span><span class="mono">${deep.running ? "Running on " + esc(deep.listen_address) : "Stopped (Passive only)"}</span></div>
    <div class="kv-row"><span class="meta">mitmproxy installed</span><span>${ca.mitmproxy_installed ? "Yes" : "No — run .\\scripts\\setup.ps1 -WithDeep"}</span></div>
    <div class="kv-row"><span class="meta">Local CA created</span><span>${ca.ca_generated ? "Yes (data\\ca)" : "Not created yet"}</span></div>
    <div class="kv-row"><span class="meta">CA trusted by your user</span><span>${ca.ca_trusted_current_user ? "Yes (CurrentUser\\Root)" : "No"}</span></div>
    ${deep.last_error ? `<div class="inline-error">${esc(deep.last_error)}</div>` : ""}
  `;

  document.getElementById("bypass-textarea").value = (bypassData.patterns || []).join("\n");

  const cfg = state.status.settings;
  document.getElementById("set-retention").value = cfg.retention_days;
  document.getElementById("set-idle").value = cfg.idle_threshold_seconds;
  document.getElementById("set-spike-mult").value = cfg.upload_spike_multiplier;
  document.getElementById("set-spike-mb").value = Math.max(1, Math.round(cfg.upload_spike_min_bytes / (1024 * 1024)));
  document.getElementById("set-ollama-enabled").checked = Boolean(cfg.ollama_enabled);
  document.getElementById("set-ollama-url").value = cfg.ollama_url || "http://127.0.0.1:11434";
  document.getElementById("set-ollama-model").value = cfg.ollama_model || "";

  await discoverLocalModels(cfg.ollama_url || "http://127.0.0.1:11434", true);

  const trustedContainer = document.getElementById("trusted-list");
  trustedContainer.innerHTML = "";
  const pairs = trustData.pairs || [];
  if (!pairs.length) {
    trustedContainer.innerHTML = `<div class="meta">No pairs marked as expected yet. Mark routine pairs from Summary or Apps to keep alerts focused on changes.</div>`;
    return;
  }
  for (const p of pairs) {
    const row = document.createElement("div");
    row.className = "hairline-row";
    row.innerHTML = `
      <div>
        <strong>${esc(p.exe_name)}</strong> → <span class="mono">${esc(p.domain)}</span>
        <span class="tag-pill ${p.trust_status === "expected" ? "tag-good" : "tag-warn"}">${esc(p.trust_status)}</span>
        <span class="meta tabular">(${formatBytes(p.total_bytes_out)} total)</span>
      </div>
      <button class="btn btn-xs btn-secondary">Reset</button>
    `;
    row.querySelector("button").addEventListener("click", async () => {
      await api("/api/trust", {
        method: "POST",
        body: JSON.stringify({ app_id: p.app_id, domain_id: p.domain_id, trust_status: "unreviewed" }),
      });
      showToast("Reset pair to New");
      await loadHygiene();
    });
    trustedContainer.appendChild(row);
  }
}

// --- Reports & Local AI Briefing ---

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
  document.getElementById("report-saved-path").textContent = data.saved_path ? `Saved to ${data.saved_path}` : "";
  const blobText = typeof data.content === "string" ? data.content : JSON.stringify(data.content, null, 2);
  const blob = new Blob([blobText], { type: format === "markdown" ? "text/markdown" : "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `netmanager_digest.${format === "markdown" ? "md" : "json"}`;
  a.click();
  URL.revokeObjectURL(url);
  showToast(`Exported ${format.toUpperCase()} report`);
}

async function toggleAiPreview() {
  const box = document.getElementById("ai-preview-box");
  if (!box.classList.contains("hidden")) {
    box.classList.add("hidden");
    return;
  }
  const data = await api(`/api/ai/preview?hours=${state.hours}`);
  box.textContent = JSON.stringify(data.context, null, 2);
  box.classList.remove("hidden");
}

async function runOllamaBriefing() {
  const enabled = Boolean(state.status?.settings?.ollama_enabled);
  if (!enabled) {
    switchView("hygiene");
    showToast("Enable Local AI Briefing here and pick a local model.");
    return;
  }
  const select = document.getElementById("overview-ai-model");
  const model = select.value || state.status?.settings?.ollama_model || "";
  const box = document.getElementById("ollama-output");
  box.textContent = `Asking local model ${model || "(auto)"} on 127.0.0.1…`;
  box.classList.remove("hidden");
  try {
    const res = await api("/api/reports/ollama-briefing", {
      method: "POST",
      body: JSON.stringify({ hours: state.hours, model: model || undefined }),
    });
    box.textContent = `Local AI (${res.model})\n\n${res.briefing}`;
  } catch (err) {
    box.textContent = `Could not generate local AI briefing: ${err.message}`;
  }
}

// --- Coordinator & Events ---

async function refreshActiveView() {
  try {
    await loadStatus();
    if (state.activeView === "overview") {
      await loadOverview();
      if (state.status?.settings?.ollama_enabled && !state.aiDiscovery) {
        await discoverLocalModels(state.status.settings.ollama_url, true);
      }
    } else if (state.activeView === "map") {
      await loadVisualMap();
    } else if (state.activeView === "apps") {
      await loadApps();
    } else if (state.activeView === "domains") {
      await loadDomains();
    } else if (state.activeView === "browsers") {
      await loadBrowsers();
    } else if (state.activeView === "hygiene") {
      await loadHygiene();
    }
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
      showAuthGate("Invalid session token.");
    }
  });

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  document.querySelectorAll("[data-hours]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      state.hours = Number(btn.dataset.hours);
      if (state.watchMode) {
        state.watchMode = false;
        state.checkpointMarkedAt = null;
        await api("/api/checkpoint/clear", { method: "POST" }).catch(() => {});
      }
      updateCheckpointChrome();
      refreshActiveView();
    });
  });

  document.getElementById("btn-watch-now").addEventListener("click", markWatchFromNow);
  document.getElementById("btn-checkpoint-reset").addEventListener("click", markWatchFromNow);
  document.getElementById("btn-checkpoint-exit").addEventListener("click", exitWatchMode);

  document.querySelectorAll("[data-app-metric]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.appMetric = btn.dataset.appMetric;
      document.querySelectorAll("[data-app-metric]").forEach((b) => b.classList.toggle("active", b === btn));
      renderTopAppsChart();
    });
  });

  document.querySelectorAll("[data-map-subview]").forEach((btn) => {
    btn.addEventListener("click", () => switchMapSubview(btn.dataset.mapSubview));
  });

  document.querySelectorAll("[data-map-lens]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const lens = btn.dataset.mapLens;
      document.querySelectorAll("[data-map-lens]").forEach((b) => b.classList.toggle("active", b === btn));
      ensureMindMap().setFilters({ lens });
    });
  });

  document.getElementById("map-hide-expected").addEventListener("change", (e) => {
    ensureMindMap().setFilters({ hideExpected: e.target.checked });
  });

  document.getElementById("btn-map-fit").addEventListener("click", () => ensureMindMap().fitToView());
  document.getElementById("btn-map-reset").addEventListener("click", () => ensureMindMap().resetLayout());
  document.getElementById("btn-map-export-svg").addEventListener("click", () => {
    const svgStr = ensureMindMap().exportSvgString();
    const blob = new Blob([svgStr], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "netmanager_mindmap.svg";
    a.click();
    URL.revokeObjectURL(url);
    showToast("Exported Mind Map as SVG");
  });
  document.getElementById("btn-map-export-png").addEventListener("click", () => {
    ensureMindMap().exportPng("netmanager_mindmap.png");
    showToast("Exported Mind Map as PNG");
  });

  document.getElementById("btn-refresh").addEventListener("click", refreshActiveView);
  document.getElementById("btn-open-report").addEventListener("click", openReportModal);
  document.getElementById("btn-close-report").addEventListener("click", () => {
    document.getElementById("report-modal").classList.add("hidden");
  });
  document.getElementById("btn-export-md").addEventListener("click", () => exportReport("markdown"));
  document.getElementById("btn-export-json").addEventListener("click", () => exportReport("json"));
  document.getElementById("btn-ai-preview").addEventListener("click", toggleAiPreview);
  document.getElementById("btn-ollama-briefing").addEventListener("click", runOllamaBriefing);

  document.getElementById("overview-ai-model").addEventListener("change", async (e) => {
    const model = e.target.value;
    if (model) {
      await api("/api/settings", { method: "POST", body: JSON.stringify({ ollama_model: model }) });
      await loadStatus();
      showToast(`Default local AI model set to ${model}`);
    }
  });

  document.getElementById("set-ollama-model-select").addEventListener("change", (e) => {
    if (e.target.value) document.getElementById("set-ollama-model").value = e.target.value;
  });

  document.getElementById("btn-detect-ai").addEventListener("click", () => {
    const url = document.getElementById("set-ollama-url").value.trim();
    discoverLocalModels(url || "http://127.0.0.1:11434", false);
  });

  document.querySelectorAll("[data-ai-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const url = btn.dataset.aiPreset;
      document.getElementById("set-ollama-url").value = url;
      discoverLocalModels(url, false);
    });
  });

  document.getElementById("btn-ack-all").addEventListener("click", async () => {
    await api("/api/alerts/ack-all", { method: "POST" });
    showToast("Dismissed all open alerts");
    await loadOverview();
  });

  document.getElementById("apps-search").addEventListener("input", loadApps);
  document.getElementById("domains-search").addEventListener("input", loadDomains);

  document.getElementById("btn-toggle-browsers").addEventListener("click", async () => {
    const next = !Boolean(state.status?.settings?.log_browsers);
    await api("/api/settings", { method: "POST", body: JSON.stringify({ log_browsers: next }) });
    await loadStatus();
    await loadBrowsers();
    showToast(next ? "Browser logging enabled (isolated in Browsers tab)" : "Browser logging turned off — Brave will not be logged");
  });

  document.getElementById("btn-purge-browsers").addEventListener("click", async () => {
    const res = await api("/api/browsers/purge", { method: "POST" });
    state.selectedBrowserId = null;
    showToast(res.message || "Cleared existing browser logs");
    await loadBrowsers();
  });

  document.getElementById("btn-save-browser-exes").addEventListener("click", async () => {
    const raw = document.getElementById("browser-exes-input").value;
    const list = raw.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
    await api("/api/settings", { method: "POST", body: JSON.stringify({ browser_exes: list }) });
    await loadStatus();
    await loadBrowsers();
    showToast(`Updated browser filter list (${list.length} executables)`);
  });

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
      showToast(res.note || `Saved ${res.patterns.length} skipped host rules`);
      await loadHygiene();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const typedModel = document.getElementById("set-ollama-model").value.trim();
    const pickedModel = document.getElementById("set-ollama-model-select").value.trim();
    const payload = {
      retention_days: Number(document.getElementById("set-retention").value),
      idle_threshold_seconds: Number(document.getElementById("set-idle").value),
      upload_spike_multiplier: Number(document.getElementById("set-spike-mult").value),
      upload_spike_min_bytes: Number(document.getElementById("set-spike-mb").value) * 1024 * 1024,
      ollama_enabled: document.getElementById("set-ollama-enabled").checked,
      ollama_url: document.getElementById("set-ollama-url").value.trim(),
      ollama_model: typedModel || pickedModel || "qwen3.5-4b-uncensored:latest",
    };
    try {
      await api("/api/settings", { method: "POST", body: JSON.stringify(payload) });
      showToast("Settings saved");
      await loadStatus();
      await discoverLocalModels(payload.ollama_url, true);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById("btn-purge").addEventListener("click", async () => {
    if (!window.confirm("Permanently delete all recorded apps, domains, alerts, and baselines from SQLite?")) return;
    await api("/api/purge", { method: "POST", body: JSON.stringify({ confirm: true }) });
    state.selectedAppId = null;
    state.selectedDomainId = null;
    showToast("All local history deleted");
    await refreshActiveView();
  });
}

bootstrapToken();
wireEvents();
if (!state.token) {
  showAuthGate();
} else {
  refreshActiveView();
  let tick = 0;
  setInterval(() => {
    if (document.visibilityState !== "visible") return;
    tick += 1;
    // Live 3-second refresh while "Watch from now" is active; calm 15-second refresh otherwise
    if (state.watchMode) {
      if (state.activeView === "overview") loadOverview().catch(() => {});
      else if (state.activeView === "map") loadVisualMap().catch(() => {});
      else if (state.activeView === "apps") loadApps().catch(() => {});
      else if (state.activeView === "domains") loadDomains().catch(() => {});
      else if (state.activeView === "browsers") loadBrowsers().catch(() => {});
    } else if (tick % 5 === 0 && state.activeView === "overview") {
      loadOverview().catch(() => {});
    }
  }, 3000);
}
