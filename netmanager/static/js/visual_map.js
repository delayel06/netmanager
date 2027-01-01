// NetManager Visual Explorer — 100% offline, zero-dependency SVG Mind Map, Sankey Flow & Activity Heatmap.

import { formatBytes } from "/static/js/charts.js";

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

function clamp(v, lo, hi) {
  return Math.max(lo, Math.min(hi, v));
}

function logScale(value, minOut, maxOut, maxIn) {
  if (!value || value <= 0) return minOut;
  const denom = Math.log10(Math.max(10, maxIn) + 1);
  const ratio = Math.log10(value + 1) / denom;
  return minOut + clamp(ratio, 0, 1) * (maxOut - minOut);
}

const CAT_COLORS = {
  "Telemetry/Analytics": "#f59e0b",
  "Crash Report": "#f43f5e",
  "Auth/Session": "#a78bfa",
  "API JSON": "#4f8ff7",
  "Form Data": "#38bdf8",
  "File/Binary Upload": "#fb923c",
  "Media/Streaming": "#34d399",
  "Encrypted (Opaque/Uninspected)": "#64748b",
};

function catColor(name) {
  return CAT_COLORS[name] || "#4f8ff7";
}

// ============================================================================
// 1. INTERACTIVE MIND MAP (PC -> Apps -> Root Companies -> Optional Subdomains)
// ============================================================================

export class MindMapController {
  constructor(container, { onSelectNode }) {
    this.container = container;
    this.onSelectNode = onSelectNode;

    this.rawData = null;
    this.lens = "all"; // all | shared | idle | sensitive
    this.hideExpected = false;
    this.selectedId = null;
    this.expandedCompanies = new Set();

    // Persistent user-dragged node positions & camera transform
    this.pinned = new Map();
    this.positions = new Map();
    this.view = { x: 0, y: 0, scale: 1 };

    // Watch-mode pulse tracking
    this.prevEdgeBytes = new Map();
    this.pulses = [];
    this.rafId = null;

    this.nodes = [];
    this.edges = [];
    this.svg = null;
    this.viewportG = null;
    this.pulseLayerG = null;
    this.dragState = null;
    this.userAdjustedCamera = false;

    this._initSvg();
    this._observeResize();
  }

  _observeResize() {
    if (typeof ResizeObserver === "undefined") return;
    let prevW = 0;
    let prevH = 0;
    this._ro = new ResizeObserver((entries) => {
      const r = entries[0]?.contentRect;
      if (!r || r.width < 100 || r.height < 100) return;
      if (Math.abs(r.width - prevW) > 12 || Math.abs(r.height - prevH) > 12) {
        prevW = r.width;
        prevH = r.height;
        if (this.nodes.length && !this.userAdjustedCamera) {
          this.fitToView();
        }
      }
    });
    this._ro.observe(this.container);
  }

  _initSvg() {
    this.container.innerHTML = "";
    const svg = svgEl("svg", {
      class: "map-svg",
      width: "100%",
      height: "100%",
      role: "img",
      "aria-label": "Interactive outbound traffic mind map",
    });

    // Subtle radial dot grid definition (quiet instrument aesthetic)
    const defs = svgEl("defs");
    const pat = svgEl("pattern", {
      id: "nm-dot-grid",
      width: "28",
      height: "28",
      patternUnits: "userSpaceOnUse",
    });
    pat.appendChild(svgEl("circle", { cx: "14", cy: "14", r: "0.9", fill: "rgba(255,255,255,0.06)" }));
    defs.appendChild(pat);
    svg.appendChild(defs);

    const bg = svgEl("rect", {
      class: "map-bg",
      x: "-10000",
      y: "-10000",
      width: "20000",
      height: "20000",
      fill: "url(#nm-dot-grid)",
    });

    const viewportG = svgEl("g", { class: "map-viewport" });
    viewportG.appendChild(bg);

    this.edgesG = svgEl("g", { class: "map-edges" });
    this.pulseLayerG = svgEl("g", { class: "map-pulses" });
    this.nodesG = svgEl("g", { class: "map-nodes" });

    viewportG.appendChild(this.edgesG);
    viewportG.appendChild(this.pulseLayerG);
    viewportG.appendChild(this.nodesG);
    svg.appendChild(viewportG);
    this.container.appendChild(svg);

    this.svg = svg;
    this.viewportG = viewportG;

    this._bindInteractions();
  }

  _bindInteractions() {
    this.svg.addEventListener("wheel", (e) => {
      e.preventDefault();
      const rect = this.svg.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const my = e.clientY - rect.top;
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      const nextScale = clamp(this.view.scale * factor, 0.3, 2.8);
      const ratio = nextScale / this.view.scale;
      this.view.x = mx - (mx - this.view.x) * ratio;
      this.view.y = my - (my - this.view.y) * ratio;
      this.view.scale = nextScale;
      this.userAdjustedCamera = true;
      this._applyTransform();
    }, { passive: false });

    this.svg.addEventListener("pointerdown", (e) => {
      if (e.button !== 0) return;
      const nodeEl = e.target.closest("[data-node-id]");
      if (nodeEl) {
        const id = nodeEl.dataset.nodeId;
        const pos = this.positions.get(id);
        if (!pos) return;
        this.dragState = {
          kind: "node",
          id,
          startX: e.clientX,
          startY: e.clientY,
          origX: pos.x,
          origY: pos.y,
          moved: false,
        };
        this.svg.setPointerCapture(e.pointerId);
      } else {
        this.dragState = {
          kind: "pan",
          startX: e.clientX,
          startY: e.clientY,
          origX: this.view.x,
          origY: this.view.y,
          moved: false,
        };
        this.svg.classList.add("panning");
        this.svg.setPointerCapture(e.pointerId);
      }
    });

    this.svg.addEventListener("pointermove", (e) => {
      if (!this.dragState) return;
      const dx = e.clientX - this.dragState.startX;
      const dy = e.clientY - this.dragState.startY;
      if (Math.hypot(dx, dy) > 4) this.dragState.moved = true;

      if (this.dragState.kind === "pan") {
        this.view.x = this.dragState.origX + dx;
        this.view.y = this.dragState.origY + dy;
        if (this.dragState.moved) this.userAdjustedCamera = true;
        this._applyTransform();
      } else if (this.dragState.kind === "node" && this.dragState.moved) {
        const nx = this.dragState.origX + dx / this.view.scale;
        const ny = this.dragState.origY + dy / this.view.scale;
        this.positions.set(this.dragState.id, { x: nx, y: ny });
        this.pinned.set(this.dragState.id, { x: nx, y: ny });
        this._updateGeometryOnly();
      }
    });

    const endDrag = (e) => {
      if (!this.dragState) return;
      const ds = this.dragState;
      this.dragState = null;
      this.svg.classList.remove("panning");
      try { this.svg.releasePointerCapture(e.pointerId); } catch {}

      if (!ds.moved) {
        if (ds.kind === "node") {
          this.selectNode(ds.id);
        } else {
          this.selectNode(null);
        }
      }
    };

    this.svg.addEventListener("pointerup", endDrag);
    this.svg.addEventListener("pointercancel", endDrag);

    this.svg.addEventListener("dblclick", (e) => {
      const nodeEl = e.target.closest("[data-node-id]");
      if (!nodeEl) return;
      const id = nodeEl.dataset.nodeId;
      if (id.startsWith("company:")) {
        this.toggleExpandCompany(id);
      }
    });
  }

  setFilters({ lens, hideExpected }) {
    if (lens !== undefined) this.lens = lens;
    if (hideExpected !== undefined) this.hideExpected = hideExpected;
    if (this.rawData) this._rebuildGraph({ animatePulses: false });
  }

  toggleExpandCompany(companyNodeId) {
    if (this.expandedCompanies.has(companyNodeId)) {
      this.expandedCompanies.delete(companyNodeId);
    } else {
      this.expandedCompanies.add(companyNodeId);
    }
    if (this.rawData) this._rebuildGraph({ animatePulses: false });
  }

  selectNode(nodeId) {
    this.selectedId = nodeId;
    this._applyFocusHighlight();
    if (this.onSelectNode) {
      const node = this.nodes.find((n) => n.id === nodeId) || null;
      const linkedEdges = node
        ? this.edges.filter((e) => e.source === node.id || e.target === node.id)
        : [];
      this.onSelectNode(node, linkedEdges, {
        expanded: node ? this.expandedCompanies.has(node.id) : false,
      });
    }
  }

  resetLayout() {
    this.pinned.clear();
    this.positions.clear();
    this.expandedCompanies.clear();
    this.userAdjustedCamera = false;
    if (this.rawData) this._rebuildGraph({ animatePulses: false });
    this.fitToView();
  }

  fitToView() {
    this.userAdjustedCamera = false;
    const rect = this.container.getBoundingClientRect();
    const w = rect.width || 1100;
    const h = rect.height || 660;
    if (!this.nodes.length) {
      this.view = { x: w / 2, y: h / 2, scale: 1 };
      this._applyTransform();
      return;
    }
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (const n of this.nodes) {
      const p = this.positions.get(n.id);
      if (!p) continue;
      minX = Math.min(minX, p.x - 110);
      maxX = Math.max(maxX, p.x + 110);
      minY = Math.min(minY, p.y - 55);
      maxY = Math.max(maxY, p.y + 68);
    }
    const bw = Math.max(160, maxX - minX);
    const bh = Math.max(160, maxY - minY);
    const scale = clamp(Math.min((w - 40) / bw, (h - 40) / bh), 0.25, 1.45);
    const cx = (minX + maxX) / 2;
    const cy = (minY + maxY) / 2;
    this.view = {
      x: w / 2 - cx * scale,
      y: h / 2 - cy * scale,
      scale,
    };
    this._applyTransform();
  }

  setData(mapData, { isWatchMode = false } = {}) {
    const hadData = this.rawData !== null;
    this.rawData = mapData;
    const newlyActiveEdges = [];

    if (isWatchMode && mapData && mapData.edges) {
      for (const e of mapData.edges) {
        const prev = this.prevEdgeBytes.get(e.id) || 0;
        if (e.bytes_out > prev) {
          newlyActiveEdges.push(e.id);
        }
        this.prevEdgeBytes.set(e.id, e.bytes_out);
      }
    } else if (!isWatchMode) {
      this.prevEdgeBytes.clear();
    }

    this._rebuildGraph({ animatePulses: isWatchMode, pulseEdgeIds: newlyActiveEdges });
    if (!hadData || !this.userAdjustedCamera) {
      requestAnimationFrame(() => this.fitToView());
    }
  }

  _rebuildGraph({ animatePulses = false, pulseEdgeIds = [] } = {}) {
    if (!this.rawData) return;

    const appById = new Map((this.rawData.apps || []).map((a) => [a.id, a]));
    const compById = new Map((this.rawData.companies || []).map((c) => [c.id, c]));

    // Apply smart filter lenses to edges first
    let edges = (this.rawData.edges || []).filter((e) => {
      if (this.hideExpected && e.trust_status === "expected") return false;
      if (this.lens === "shared") {
        const c = compById.get(e.target);
        return Boolean(c && c.shared);
      }
      if (this.lens === "idle") {
        return Number(e.idle_bytes_out || 0) > 0;
      }
      if (this.lens === "sensitive") {
        return Boolean(e.has_sensitive) || e.trust_status !== "expected";
      }
      return true;
    });

    const visibleAppIds = new Set(edges.map((e) => e.source));
    const visibleCompIds = new Set(edges.map((e) => e.target));

    const nodes = [];
    const renderEdges = [];

    if (visibleAppIds.size === 0) {
      this.nodes = [];
      this.edges = [];
      this._renderEmpty();
      if (this.onSelectNode) this.onSelectNode(null, [], { expanded: false });
      return;
    }

    // Hub node: Your PC
    const totalOut = Array.from(visibleAppIds).reduce(
      (sum, id) => sum + Number(appById.get(id)?.bytes_out || 0),
      0
    );
    nodes.push({
      id: "pc:hub",
      kind: "hub",
      label: "Your PC",
      bytes_out: totalOut,
      app_count: visibleAppIds.size,
      company_count: visibleCompIds.size,
    });

    const appsList = Array.from(visibleAppIds)
      .map((id) => appById.get(id))
      .filter(Boolean)
      .sort((a, b) => b.bytes_out - a.bytes_out);

    const compsList = Array.from(visibleCompIds)
      .map((id) => compById.get(id))
      .filter(Boolean);

    for (const a of appsList) {
      nodes.push(a);
      renderEdges.push({
        id: `hub->${a.id}`,
        kind: "hub-app",
        source: "pc:hub",
        target: a.id,
        bytes_out: a.bytes_out,
        idle_bytes_out: a.idle_bytes_out,
        has_sensitive: a.has_sensitive,
        trust_status: a.has_unreviewed ? "unreviewed" : "expected",
      });
    }

    for (const c of compsList) {
      nodes.push(c);
    }

    for (const e of edges) {
      renderEdges.push({ ...e, kind: "app-company" });
    }

    // Optional expanded subdomain leaf nodes
    for (const compId of this.expandedCompanies) {
      if (!visibleCompIds.has(compId)) continue;
      const comp = compById.get(compId);
      if (!comp || !comp.subdomains || comp.subdomains.length <= 1) continue;
      for (const sub of comp.subdomains.slice(0, 10)) {
        const subId = `sub:${comp.company}:${sub.domain}`;
        nodes.push({
          id: subId,
          kind: "subdomain",
          label: sub.domain,
          parentCompanyId: compId,
          bytes_out: sub.bytes_out,
          conn_count: sub.conn_count,
          apps: sub.apps,
        });
        renderEdges.push({
          id: `${compId}->${subId}`,
          kind: "company-sub",
          source: compId,
          target: subId,
          bytes_out: sub.bytes_out,
          trust_status: "unreviewed",
        });
      }
    }

    this.nodes = nodes;
    this.edges = renderEdges;
    this._computeLayout(appsList, compsList, edges);
    this._renderFullSvg();
    this._applyFocusHighlight();

    // Trigger subtle live pulses along edges that sent new bytes in Watch mode
    if (animatePulses && pulseEdgeIds.length && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      const pulseSet = new Set(pulseEdgeIds);
      for (const e of renderEdges) {
        if (e.kind === "app-company" && pulseSet.has(e.id)) {
          this._spawnPulse(`hub->${e.source}`, "#4f8ff7");
          this._spawnPulse(e.id, e.has_sensitive ? "#f43f5e" : "#4f8ff7");
        }
      }
    }

    // Re-sync inspector drawer if a node is still selected
    if (this.selectedId) {
      if (this.nodes.some((n) => n.id === this.selectedId)) {
        this.selectNode(this.selectedId);
      } else {
        this.selectNode(null);
      }
    }
  }

  _computeLayout(appsList, compsList, appCompEdges) {
    // Center hub
    this.positions.set("pc:hub", this.pinned.get("pc:hub") || { x: 0, y: 0 });

    const appCount = appsList.length;
    const appRadius = clamp(150 + appCount * 7, 175, 290);
    const appAngles = new Map();

    appsList.forEach((a, i) => {
      const angle = (i / Math.max(1, appCount)) * Math.PI * 2 - Math.PI / 2;
      appAngles.set(a.id, angle);
      if (this.pinned.has(a.id)) {
        this.positions.set(a.id, { ...this.pinned.get(a.id) });
      } else {
        this.positions.set(a.id, {
          x: Math.cos(angle) * appRadius,
          y: Math.sin(angle) * appRadius,
        });
      }
    });

    // Place each company near the average angle of the apps that contact it
    // Use an elliptical aspect ratio (wider horizontally) so graphs fill widescreen monitors naturally!
    const compRadiusY = appRadius + clamp(175 + compsList.length * 4.5, 195, 340);
    const compRadiusX = compRadiusY * 1.28;
    const compAngles = [];
    for (const c of compsList) {
      const linkedApps = appCompEdges.filter((e) => e.target === c.id).map((e) => e.source);
      let sx = 0, sy = 0;
      for (const aid of linkedApps) {
        const ang = appAngles.get(aid) || 0;
        sx += Math.cos(ang);
        sy += Math.sin(ang);
      }
      const baseAngle = Math.atan2(sy, sx);
      compAngles.push({ comp: c, angle: baseAngle });
    }
    compAngles.sort((a, b) => a.angle - b.angle);

    // Spread companies gently so labels don't stack on top of each other
    const nComp = compAngles.length;
    const minSep = (Math.PI * 2) / Math.max(nComp, 12);
    compAngles.forEach((item, idx) => {
      const c = item.comp;
      if (this.pinned.has(c.id)) {
        this.positions.set(c.id, { ...this.pinned.get(c.id) });
        return;
      }
      // Blend natural centroid angle with even angular spacing
      const evenAngle = (idx / Math.max(1, nComp)) * Math.PI * 2 - Math.PI / 2;
      const angle = nComp <= 4 ? item.angle : evenAngle;
      // Pull shared companies slightly inward so they stand out visually
      const delta = c.shared ? -34 : (idx % 2 === 0 ? 18 : -14);
      this.positions.set(c.id, {
        x: Math.cos(angle) * (compRadiusX + delta),
        y: Math.sin(angle) * (compRadiusY + delta),
      });
    });

    // Quick non-overlapping repulsion relaxation on unpinned company nodes
    const unpinnedComps = compsList.filter((c) => !this.pinned.has(c.id));
    for (let iter = 0; iter < 35; iter++) {
      for (let i = 0; i < unpinnedComps.length; i++) {
        for (let j = i + 1; j < unpinnedComps.length; j++) {
          const p1 = this.positions.get(unpinnedComps[i].id);
          const p2 = this.positions.get(unpinnedComps[j].id);
          const dx = p2.x - p1.x;
          const dy = p2.y - p1.y;
          const dist = Math.hypot(dx, dy) || 0.1;
          const minDist = 76;
          if (dist < minDist) {
            const push = (minDist - dist) * 0.35;
            const ux = dx / dist;
            const uy = dy / dist;
            p1.x -= ux * push;
            p1.y -= uy * push;
            p2.x += ux * push;
            p2.y += uy * push;
          }
        }
      }
    }

    // Subdomain leaves sprout radially outside their parent company
    const subsByParent = new Map();
    for (const n of this.nodes) {
      if (n.kind === "subdomain") {
        const arr = subsByParent.get(n.parentCompanyId) || [];
        arr.push(n);
        subsByParent.set(n.parentCompanyId, arr);
      }
    }
    for (const [compId, subs] of subsByParent.entries()) {
      const cp = this.positions.get(compId) || { x: 200, y: 0 };
      const baseAngle = Math.atan2(cp.y, cp.x);
      const spread = Math.min(Math.PI * 0.85, subs.length * 0.28);
      subs.forEach((s, i) => {
        if (this.pinned.has(s.id)) {
          this.positions.set(s.id, { ...this.pinned.get(s.id) });
          return;
        }
        const offset = subs.length === 1 ? 0 : -spread / 2 + (i / (subs.length - 1)) * spread;
        const ang = baseAngle + offset;
        this.positions.set(s.id, {
          x: cp.x + Math.cos(ang) * 115,
          y: cp.y + Math.sin(ang) * 115,
        });
      });
    }
  }

  _edgePathD(e) {
    const p1 = this.positions.get(e.source);
    const p2 = this.positions.get(e.target);
    if (!p1 || !p2) return "";
    const mx = (p1.x + p2.x) / 2;
    const my = (p1.y + p2.y) / 2;
    // Slight organic curve perpendicular to the segment
    const dx = p2.x - p1.x;
    const dy = p2.y - p1.y;
    const curve = e.kind === "hub-app" ? 0.06 : 0.12;
    const cx = mx - dy * curve;
    const cy = my + dx * curve;
    return `M ${p1.x.toFixed(1)} ${p1.y.toFixed(1)} Q ${cx.toFixed(1)} ${cy.toFixed(1)} ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }

  _renderEmpty() {
    this.edgesG.innerHTML = "";
    this.nodesG.innerHTML = "";
    this.pulseLayerG.innerHTML = "";
    const txt = svgEl("text", {
      x: "0",
      y: "0",
      fill: "#8b93a1",
      "font-size": "14",
      "text-anchor": "middle",
    });
    txt.textContent = "No outbound connections match the current time window and lens.";
    this.nodesG.appendChild(txt);
    this.fitToView();
  }

  _renderFullSvg() {
    this.edgesG.innerHTML = "";
    this.nodesG.innerHTML = "";

    const maxBytes = Math.max(...this.edges.map((e) => Number(e.bytes_out || 0)), 1024);

    // 1. Render Edges
    for (const e of this.edges) {
      const sw = logScale(e.bytes_out, 1.2, 5.0, maxBytes);
      let stroke = "rgba(148, 163, 184, 0.28)";
      let dash = "";
      if (e.has_sensitive) {
        stroke = "rgba(244, 63, 94, 0.65)";
      } else if (Number(e.idle_bytes_out || 0) > 0 && this.lens === "idle") {
        stroke = "rgba(245, 158, 11, 0.62)";
      } else if (e.kind === "hub-app") {
        stroke = "rgba(79, 143, 247, 0.35)";
      } else if (e.trust_status === "expected") {
        stroke = "rgba(52, 211, 153, 0.30)";
        dash = "4 4";
      }

      const path = svgEl("path", {
        d: this._edgePathD(e),
        fill: "none",
        stroke,
        "stroke-width": sw.toFixed(1),
        "stroke-linecap": "round",
        "data-edge-id": e.id,
        "data-source": e.source,
        "data-target": e.target,
        class: "map-edge",
      });
      if (dash) path.setAttribute("stroke-dasharray", dash);
      const title = svgEl("title");
      title.textContent = `${e.exe_name || "Your PC"} → ${e.company || e.target}: ${formatBytes(e.bytes_out)} sent`;
      path.appendChild(title);
      this.edgesG.appendChild(path);
    }

    // 2. Render Nodes
    const maxNodeBytes = Math.max(...this.nodes.map((n) => Number(n.bytes_out || 0)), 1024);

    for (const n of this.nodes) {
      const pos = this.positions.get(n.id) || { x: 0, y: 0 };
      const g = svgEl("g", {
        class: `map-node map-node-${n.kind}`,
        transform: `translate(${pos.x.toFixed(1)}, ${pos.y.toFixed(1)})`,
        "data-node-id": n.id,
      });

      let r = 12;
      let fill = "#1d2026";
      let stroke = "rgba(255,255,255,0.28)";
      let halo = null;

      if (n.kind === "hub") {
        r = 26;
        fill = "#16181c";
        stroke = "#4f8ff7";
      } else if (n.kind === "app") {
        r = logScale(n.bytes_out, 11, 22, maxNodeBytes);
        fill = "#192231";
        stroke = "#4f8ff7";
        if (n.has_sensitive) halo = "rgba(244, 63, 94, 0.45)";
        else if (Number(n.idle_bytes_out || 0) > 0) halo = "rgba(245, 158, 11, 0.35)";
      } else if (n.kind === "company") {
        r = logScale(n.bytes_out, 9, 19, maxNodeBytes);
        fill = n.shared ? "#1e1f33" : "#181b20";
        stroke = n.shared ? "#818cf8" : "rgba(255,255,255,0.34)";
        if (n.has_sensitive) halo = "rgba(244, 63, 94, 0.45)";
      } else if (n.kind === "subdomain") {
        r = 6.5;
        fill = "#16181c";
        stroke = "#64748b";
      }

      if (halo) {
        g.appendChild(svgEl("circle", {
          r: (r + 5).toFixed(1),
          fill: "none",
          stroke: halo,
          "stroke-width": "2",
        }));
      }

      g.appendChild(svgEl("circle", {
        r: r.toFixed(1),
        fill,
        stroke,
        "stroke-width": n.kind === "hub" ? "2.2" : "1.6",
      }));

      // Shared badge dot on companies contacted by 2+ apps
      if (n.kind === "company" && n.shared) {
        const badge = svgEl("text", {
          y: "3.5",
          fill: "#c7d2fe",
          "font-size": "9.5",
          "font-weight": "600",
          "text-anchor": "middle",
        });
        badge.textContent = String(n.app_count);
        g.appendChild(badge);
      }

      const lbl = svgEl("text", {
        y: (r + 14).toFixed(1),
        fill: n.kind === "subdomain" ? "#8b93a1" : "#eef0f4",
        "font-size": n.kind === "hub" ? "12.5" : n.kind === "subdomain" ? "10" : "11.5",
        "font-weight": n.kind === "hub" || n.kind === "app" ? "600" : "400",
        "text-anchor": "middle",
        class: "map-label",
      });
      const labelText = n.label.length > 26 ? `${n.label.slice(0, 24)}…` : n.label;
      lbl.textContent = labelText;
      g.appendChild(lbl);

      if (n.kind !== "subdomain" && n.bytes_out > 0) {
        const sub = svgEl("text", {
          y: (r + 26).toFixed(1),
          fill: "#8b93a1",
          "font-size": "10",
          "text-anchor": "middle",
          class: "map-sublabel",
        });
        sub.textContent = formatBytes(n.bytes_out);
        g.appendChild(sub);
      }

      const title = svgEl("title");
      title.textContent = `${n.label} — ${formatBytes(n.bytes_out)} sent`;
      g.appendChild(title);

      this.nodesG.appendChild(g);
    }
  }

  _updateGeometryOnly() {
    this.edgesG.querySelectorAll("[data-edge-id]").forEach((el) => {
      const e = this.edges.find((x) => x.id === el.dataset.edgeId);
      if (e) el.setAttribute("d", this._edgePathD(e));
    });
    this.nodesG.querySelectorAll("[data-node-id]").forEach((el) => {
      const pos = this.positions.get(el.dataset.nodeId);
      if (pos) el.setAttribute("transform", `translate(${pos.x.toFixed(1)}, ${pos.y.toFixed(1)})`);
    });
  }

  _applyFocusHighlight() {
    if (!this.selectedId) {
      this.nodesG.querySelectorAll("[data-node-id]").forEach((el) => {
        el.classList.remove("dimmed", "selected");
      });
      this.edgesG.querySelectorAll("[data-edge-id]").forEach((el) => {
        el.classList.remove("dimmed", "highlighted");
      });
      return;
    }

    const neighborIds = new Set([this.selectedId]);
    for (const e of this.edges) {
      if (e.source === this.selectedId) neighborIds.add(e.target);
      if (e.target === this.selectedId) neighborIds.add(e.source);
    }

    this.nodesG.querySelectorAll("[data-node-id]").forEach((el) => {
      const id = el.dataset.nodeId;
      el.classList.toggle("selected", id === this.selectedId);
      el.classList.toggle("dimmed", !neighborIds.has(id));
    });
    this.edgesG.querySelectorAll("[data-edge-id]").forEach((el) => {
      const linked = el.dataset.source === this.selectedId || el.dataset.target === this.selectedId;
      el.classList.toggle("highlighted", linked);
      el.classList.toggle("dimmed", !linked);
    });
  }

  _applyTransform() {
    if (!this.viewportG) return;
    this.viewportG.setAttribute(
      "transform",
      `translate(${this.view.x.toFixed(1)}, ${this.view.y.toFixed(1)}) scale(${this.view.scale.toFixed(3)})`
    );
  }

  _spawnPulse(edgeId, color) {
    const pathEl = this.edgesG.querySelector(`[data-edge-id="${CSS.escape(edgeId)}"]`);
    if (!pathEl) return;
    const dot = svgEl("circle", { r: "3.5", fill: color, opacity: "0.95" });
    this.pulseLayerG.appendChild(dot);
    this.pulses.push({
      pathEl,
      dot,
      start: performance.now(),
      duration: 1100,
    });
    if (!this.rafId) {
      this.rafId = requestAnimationFrame((ts) => this._tickPulses(ts));
    }
  }

  _tickPulses(now) {
    const remaining = [];
    for (const p of this.pulses) {
      const t = (now - p.start) / p.duration;
      if (t >= 1 || !p.pathEl.isConnected) {
        p.dot.remove();
        continue;
      }
      try {
        const len = p.pathEl.getTotalLength();
        const pt = p.pathEl.getPointAtLength(len * t);
        p.dot.setAttribute("cx", pt.x.toFixed(1));
        p.dot.setAttribute("cy", pt.y.toFixed(1));
        p.dot.setAttribute("opacity", String((1 - t * 0.6).toFixed(2)));
        remaining.push(p);
      } catch {
        p.dot.remove();
      }
    }
    this.pulses = remaining;
    if (this.pulses.length) {
      this.rafId = requestAnimationFrame((ts) => this._tickPulses(ts));
    } else {
      this.rafId = null;
    }
  }

  exportSvgString() {
    const rect = this.container.getBoundingClientRect();
    const w = Math.round(rect.width || 1000);
    const h = Math.round(rect.height || 620);
    const clone = this.svg.cloneNode(true);
    clone.setAttribute("xmlns", SVG_NS);
    clone.setAttribute("width", String(w));
    clone.setAttribute("height", String(h));
    clone.setAttribute("viewBox", `0 0 ${w} ${h}`);
    const bgRect = svgEl("rect", { width: String(w), height: String(h), fill: "#101113" });
    clone.insertBefore(bgRect, clone.firstChild);
    const style = document.createElementNS(SVG_NS, "style");
    style.textContent = `text { font-family: "Segoe UI", system-ui, sans-serif; }`;
    clone.insertBefore(style, clone.firstChild);
    return new XMLSerializer().serializeToString(clone);
  }

  exportPng(filename = "netmanager_map.png") {
    const svgStr = this.exportSvgString();
    const rect = this.container.getBoundingClientRect();
    const w = Math.round(rect.width || 1000);
    const h = Math.round(rect.height || 620);
    const blob = new Blob([svgStr], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = w * 2;
      canvas.height = h * 2;
      const ctx = canvas.getContext("2d");
      ctx.scale(2, 2);
      ctx.drawImage(img, 0, 0, w, h);
      URL.revokeObjectURL(url);
      canvas.toBlob((pngBlob) => {
        if (!pngBlob) return;
        const pngUrl = URL.createObjectURL(pngBlob);
        const a = document.createElement("a");
        a.href = pngUrl;
        a.download = filename;
        a.click();
        URL.revokeObjectURL(pngUrl);
      }, "image/png");
    };
    img.src = url;
  }
}

// ============================================================================
// 2. OUTBOUND FLOW SANKEY (Apps -> Data Categories -> Root Companies)
// ============================================================================

export function renderSankeySvg(container, sankey) {
  container.innerHTML = "";
  if (!sankey || !sankey.apps || !sankey.apps.length) {
    container.innerHTML = `<div class="empty-state">No outbound flows recorded in this time window yet.</div>`;
    return;
  }

  const width = 1220;
  const height = 560;
  const padY = 28;
  const colW = 14;
  const xApp = 210;
  const xCat = 600;
  const xComp = 990;

  // Compute node totals per column
  const appTotals = new Map();
  const catTotals = new Map();
  const compTotals = new Map();

  for (const l of sankey.app_to_cat || []) {
    appTotals.set(l.source, (appTotals.get(l.source) || 0) + l.value);
    catTotals.set(l.target, (catTotals.get(l.target) || 0) + l.value);
  }
  for (const l of sankey.cat_to_company || []) {
    compTotals.set(l.target, (compTotals.get(l.target) || 0) + l.value);
    if (!catTotals.has(l.source)) {
      catTotals.set(l.source, (catTotals.get(l.source) || 0) + l.value);
    }
  }

  function layoutColumn(names, totalsMap) {
    const gap = 10;
    const usableH = height - padY * 2 - gap * Math.max(0, names.length - 1);
    const grand = Math.max(1, Array.from(totalsMap.values()).reduce((a, b) => a + b, 0));
    let y = padY;
    const map = new Map();
    for (const name of names) {
      const val = totalsMap.get(name) || 1;
      const h = Math.max(10, (val / grand) * usableH);
      map.set(name, { name, y, h, val, outOffset: 0, inOffset: 0 });
      y += h + gap;
    }
    return map;
  }

  const appsPos = layoutColumn(sankey.apps, appTotals);
  const catsPos = layoutColumn(sankey.categories, catTotals);
  const compsPos = layoutColumn(sankey.companies, compTotals);

  const svg = svgEl("svg", {
    viewBox: `0 0 ${width} ${height}`,
    width: "100%",
    height: String(height),
    role: "img",
    "aria-label": "Outbound flow Sankey diagram from apps to data categories to root companies",
  });

  // Column headings
  for (const [label, x, anchor] of [
    ["Applications", xApp, "end"],
    ["Data type", xCat + colW / 2, "middle"],
    ["Companies (eTLD+1)", xComp + colW, "start"],
  ]) {
    const hdr = svgEl("text", { x, y: "14", fill: "#8b93a1", "font-size": "11.5", "text-anchor": anchor });
    hdr.textContent = label;
    svg.appendChild(hdr);
  }

  const ribbonG = svgEl("g");
  svg.appendChild(ribbonG);

  function drawRibbon(src, dst, x1, x2, val, color, tooltip) {
    const sh = Math.max(2, (val / Math.max(1, src.val)) * src.h);
    const dh = Math.max(2, (val / Math.max(1, dst.val)) * dst.h);
    const y1 = src.y + src.outOffset + sh / 2;
    const y2 = dst.y + dst.inOffset + dh / 2;
    src.outOffset += sh;
    dst.inOffset += dh;
    const cx = (x1 + x2) / 2;
    const path = svgEl("path", {
      d: `M ${x1} ${y1.toFixed(1)} C ${cx} ${y1.toFixed(1)}, ${cx} ${y2.toFixed(1)}, ${x2} ${y2.toFixed(1)}`,
      fill: "none",
      stroke: color,
      "stroke-width": Math.max(2, Math.min(sh, dh)).toFixed(1),
      opacity: "0.34",
      class: "sankey-ribbon",
    });
    const t = svgEl("title");
    t.textContent = tooltip;
    path.appendChild(t);
    ribbonG.appendChild(path);
  }

  for (const l of sankey.app_to_cat || []) {
    const src = appsPos.get(l.source);
    const dst = catsPos.get(l.target);
    if (src && dst) {
      drawRibbon(src, dst, xApp + colW, xCat, l.value, catColor(l.target), `${l.source} → ${l.target}: ${formatBytes(l.value)}`);
    }
  }
  for (const l of sankey.cat_to_company || []) {
    const src = catsPos.get(l.source);
    const dst = compsPos.get(l.target);
    if (src && dst) {
      drawRibbon(src, dst, xCat + colW, xComp, l.value, catColor(l.source), `${l.source} → ${l.target}: ${formatBytes(l.value)}`);
    }
  }

  // Draw column node bars & labels
  function drawColumnNodes(posMap, x, colorFn, labelSide) {
    for (const n of posMap.values()) {
      svg.appendChild(svgEl("rect", {
        x,
        y: n.y.toFixed(1),
        width: colW,
        height: n.h.toFixed(1),
        rx: "3",
        fill: colorFn(n.name),
      }));
      const lx = labelSide === "left" ? x - 8 : labelSide === "right" ? x + colW + 8 : x + colW / 2;
      const anchor = labelSide === "left" ? "end" : labelSide === "right" ? "start" : "middle";
      const ly = labelSide === "center" ? n.y - 4 : n.y + n.h / 2 + 4;
      const txt = svgEl("text", {
        x: lx,
        y: ly.toFixed(1),
        fill: "#eef0f4",
        "font-size": "11.5",
        "text-anchor": anchor,
      });
      const short = n.name.length > 22 ? `${n.name.slice(0, 20)}…` : n.name;
      txt.textContent = labelSide === "center" ? short : `${short} (${formatBytes(n.val)})`;
      svg.appendChild(txt);
    }
  }

  drawColumnNodes(appsPos, xApp, () => "#4f8ff7", "left");
  drawColumnNodes(catsPos, xCat, catColor, "center");
  drawColumnNodes(compsPos, xComp, () => "#818cf8", "right");

  container.appendChild(svg);
}

// ============================================================================
// 3. ACTIVITY HEATMAP (Apps x Time Slots, Amber Dot = Sent While Away)
// ============================================================================

export function renderHeatmapSvg(container, heatmap, { onClickApp } = {}) {
  container.innerHTML = "";
  if (!heatmap || !heatmap.rows || !heatmap.rows.length || !heatmap.slots || !heatmap.slots.length) {
    container.innerHTML = `<div class="empty-state">No time-bucketed app activity recorded in this window yet.</div>`;
    return;
  }

  const rows = heatmap.rows;
  const slots = heatmap.slots;
  const labelW = 165;
  const cellSize = clamp(Math.floor(740 / Math.max(slots.length, 1)), 16, 28);
  const gap = 3;
  const padT = 32;
  const width = labelW + slots.length * (cellSize + gap) + 16;
  const height = padT + rows.length * (cellSize + gap) + 24;

  let maxBytes = 1;
  for (const r of rows) {
    for (const c of r.cells) {
      if (c.bytes_out > maxBytes) maxBytes = c.bytes_out;
    }
  }

  const svg = svgEl("svg", {
    viewBox: `0 0 ${width} ${height}`,
    width: "100%",
    height: String(Math.max(160, height)),
    role: "img",
    "aria-label": "App outbound activity heatmap across time slots",
  });

  // Time labels on top (show ~6 evenly spaced timestamps)
  const step = Math.max(1, Math.ceil(slots.length / 6));
  slots.forEach((ts, idx) => {
    if (idx % step !== 0 && idx !== slots.length - 1) return;
    const x = labelW + idx * (cellSize + gap) + cellSize / 2;
    const lbl = svgEl("text", {
      x: x.toFixed(1),
      y: "18",
      fill: "#8b93a1",
      "font-size": "10.5",
      "text-anchor": "middle",
    });
    lbl.textContent = new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    svg.appendChild(lbl);
  });

  rows.forEach((row, rIdx) => {
    const y = padT + rIdx * (cellSize + gap);
    const lbl = svgEl("text", {
      x: String(labelW - 10),
      y: (y + cellSize * 0.68).toFixed(1),
      fill: "#eef0f4",
      "font-size": "12",
      "text-anchor": "end",
      class: "heatmap-app-label",
    });
    lbl.textContent = row.exe_name.length > 21 ? `${row.exe_name.slice(0, 19)}…` : row.exe_name;
    if (onClickApp) {
      lbl.style.cursor = "pointer";
      lbl.addEventListener("click", () => onClickApp(row.app_id));
    }
    svg.appendChild(lbl);

    row.cells.forEach((cell, cIdx) => {
      const x = labelW + cIdx * (cellSize + gap);
      const intensity = cell.bytes_out > 0 ? logScale(cell.bytes_out, 0.22, 0.95, maxBytes) : 0;
      const fill = cell.bytes_out > 0
        ? `rgba(79, 143, 247, ${intensity.toFixed(2)})`
        : "rgba(255, 255, 255, 0.04)";
      const rect = svgEl("rect", {
        x: x.toFixed(1),
        y: y.toFixed(1),
        width: String(cellSize),
        height: String(cellSize),
        rx: "3",
        fill,
        stroke: cell.idle_bytes_out > 0 ? "#f59e0b" : "rgba(255,255,255,0.05)",
        "stroke-width": cell.idle_bytes_out > 0 ? "1.3" : "1",
      });
      const tsStr = new Date(cell.bucket_start * 1000).toLocaleString([], {
        month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
      });
      const title = svgEl("title");
      title.textContent = `${row.exe_name} @ ${tsStr}: ${formatBytes(cell.bytes_out)} sent (${formatBytes(cell.idle_bytes_out)} while away, ${cell.conn_count} conns)`;
      rect.appendChild(title);
      svg.appendChild(rect);
    });
  });

  container.appendChild(svg);
}
