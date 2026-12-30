// Zero-dependency local chart renderers (DOM + inline SVG).

export function formatBytes(num) {
  const n = Number(num || 0);
  if (n < 1024) return `${Math.round(n)} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let val = n / 1024;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i += 1;
  }
  return `${val.toFixed(1)} ${units[i]}`;
}

export function renderHorizontalBars(container, items, { valueKey, labelKey, formatValue, altColor = false, onClick }) {
  container.innerHTML = "";
  if (!items || items.length === 0) {
    container.innerHTML = `<div class="muted small" style="padding:24px 0">No outbound activity recorded in this window yet.</div>`;
    return;
  }
  const maxVal = Math.max(...items.map((x) => Number(x[valueKey] || 0)), 1);
  for (const item of items.slice(0, 8)) {
    const val = Number(item[valueKey] || 0);
    const pct = Math.max(3, Math.round((val / maxVal) * 100));
    const row = document.createElement("div");
    row.className = "bar-row";
    row.title = item.exe_path || item[labelKey];
    row.innerHTML = `
      <span class="bar-label"></span>
      <span class="bar-track"><span class="bar-fill ${altColor ? "alt" : ""}" style="width:${pct}%"></span></span>
      <span class="bar-val"></span>
    `;
    row.querySelector(".bar-label").textContent = item[labelKey];
    row.querySelector(".bar-val").textContent = formatValue(val);
    if (onClick) row.addEventListener("click", () => onClick(item));
    container.appendChild(row);
  }
}

export function renderTimelineSvg(container, buckets) {
  container.innerHTML = "";
  if (!buckets || buckets.length === 0) {
    container.innerHTML = `<div class="muted small" style="padding:24px 0">No timeline rollups yet.</div>`;
    return;
  }
  const width = 560;
  const height = 155;
  const padL = 8;
  const padR = 8;
  const padT = 12;
  const padB = 22;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const maxBytes = Math.max(...buckets.map((b) => Number(b.bytes_out || 0)), 1);
  const slotW = plotW / Math.max(buckets.length, 1);
  const barW = Math.max(3, Math.min(18, slotW - 2));

  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("width", "100%");
  svg.setAttribute("height", String(height));

  // Baseline gridline
  const axis = document.createElementNS(svgNS, "line");
  axis.setAttribute("x1", String(padL));
  axis.setAttribute("x2", String(width - padR));
  axis.setAttribute("y1", String(height - padB));
  axis.setAttribute("y2", String(height - padB));
  axis.setAttribute("stroke", "#233041");
  svg.appendChild(axis);

  buckets.forEach((b, idx) => {
    const out = Number(b.bytes_out || 0);
    const idle = Number(b.idle_bytes_out || 0);
    const h = Math.max(2, Math.round((out / maxBytes) * plotH));
    const idleH = Math.min(h, Math.round((idle / maxBytes) * plotH));
    const x = padL + idx * slotW + (slotW - barW) / 2;
    const y = height - padB - h;

    const rect = document.createElementNS(svgNS, "rect");
    rect.setAttribute("x", x.toFixed(1));
    rect.setAttribute("y", y.toFixed(1));
    rect.setAttribute("width", barW.toFixed(1));
    rect.setAttribute("height", String(h));
    rect.setAttribute("rx", "2");
    rect.setAttribute("fill", "#38bdf8");
    const tsLabel = new Date(b.bucket_start * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const title = document.createElementNS(svgNS, "title");
    title.textContent = `${tsLabel}: ${formatBytes(out)} out (${formatBytes(idle)} idle, ${b.conn_count} conns)`;
    rect.appendChild(title);
    svg.appendChild(rect);

    if (idleH > 0) {
      const iRect = document.createElementNS(svgNS, "rect");
      iRect.setAttribute("x", x.toFixed(1));
      iRect.setAttribute("y", String(height - padB - idleH));
      iRect.setAttribute("width", barW.toFixed(1));
      iRect.setAttribute("height", String(idleH));
      iRect.setAttribute("rx", "2");
      iRect.setAttribute("fill", "#f59e0b");
      svg.appendChild(iRect);
    }
  });

  // First & last timestamps
  const firstTs = new Date(buckets[0].bucket_start * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  const lastTs = new Date(buckets[buckets.length - 1].bucket_start * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  for (const [txt, xPos, anchor] of [[firstTs, padL, "start"], [`Peak: ${formatBytes(maxBytes)}`, width / 2, "middle"], [lastTs, width - padR, "end"]]) {
    const lbl = document.createElementNS(svgNS, "text");
    lbl.setAttribute("x", String(xPos));
    lbl.setAttribute("y", String(height - 5));
    lbl.setAttribute("fill", "#8b9bb0");
    lbl.setAttribute("font-size", "10");
    lbl.setAttribute("text-anchor", anchor);
    lbl.textContent = txt;
    svg.appendChild(lbl);
  }

  container.appendChild(svg);
}
