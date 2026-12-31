// Zero-dependency local chart renderers (quiet graphite/blue instrument aesthetic).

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

export function renderHorizontalBars(container, items, { valueKey, labelKey, formatValue, onClick }) {
  container.innerHTML = "";
  if (!items || items.length === 0) {
    container.innerHTML = `<div class="meta" style="padding:16px 0">No outbound app activity recorded in this window yet.</div>`;
    return;
  }
  const maxVal = Math.max(...items.map((x) => Number(x[valueKey] || 0)), 1);
  for (const item of items.slice(0, 8)) {
    const val = Number(item[valueKey] || 0);
    const pct = Math.max(3, Math.round((val / maxVal) * 100));
    const row = document.createElement("div");
    row.className = "bar-row";
    row.tabIndex = 0;
    row.setAttribute("role", "button");
    row.title = item.exe_path || item[labelKey];
    row.innerHTML = `
      <span class="bar-label"></span>
      <span class="bar-track"><span class="bar-fill" style="width:${pct}%"></span></span>
      <span class="bar-val"></span>
    `;
    row.querySelector(".bar-label").textContent = item[labelKey];
    row.querySelector(".bar-val").textContent = formatValue(val);
    if (onClick) {
      row.addEventListener("click", () => onClick(item));
      row.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onClick(item);
        }
      });
    }
    container.appendChild(row);
  }
}

export function renderTimelineSvg(container, buckets) {
  container.innerHTML = "";
  if (!buckets || buckets.length === 0) {
    container.innerHTML = `<div class="meta" style="padding:16px 0">No activity recorded yet.</div>`;
    return;
  }
  const width = 460;
  const height = 120;
  const padX = 4;
  const padT = 8;
  const padB = 22;
  const plotW = width - padX * 2;
  const plotH = height - padT - padB;

  const maxBytes = Math.max(...buckets.map((b) => Number(b.bytes_out || 0)), 1);
  const slotW = plotW / Math.max(buckets.length, 1);
  const barW = Math.max(3, Math.min(14, slotW - 2));

  const svgNS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(svgNS, "svg");
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.setAttribute("width", "100%");
  svg.setAttribute("height", String(height));
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Outbound volume over time");

  const axis = document.createElementNS(svgNS, "line");
  axis.setAttribute("x1", String(padX));
  axis.setAttribute("x2", String(width - padX));
  axis.setAttribute("y1", String(height - padB));
  axis.setAttribute("y2", String(height - padB));
  axis.setAttribute("stroke", "rgba(255,255,255,0.12)");
  svg.appendChild(axis);

  buckets.forEach((b, idx) => {
    const out = Number(b.bytes_out || 0);
    const idle = Number(b.idle_bytes_out || 0);
    const h = Math.max(2, Math.round((out / maxBytes) * plotH));
    const idleH = Math.min(h, Math.round((idle / maxBytes) * plotH));
    const x = padX + idx * slotW + (slotW - barW) / 2;
    const y = height - padB - h;

    const rect = document.createElementNS(svgNS, "rect");
    rect.setAttribute("x", x.toFixed(1));
    rect.setAttribute("y", y.toFixed(1));
    rect.setAttribute("width", barW.toFixed(1));
    rect.setAttribute("height", String(h));
    rect.setAttribute("rx", "1.5");
    rect.setAttribute("fill", "#4f8ff7");
    const tsLabel = new Date(b.bucket_start * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const title = document.createElementNS(svgNS, "title");
    title.textContent = `${tsLabel}: ${formatBytes(out)} sent (${formatBytes(idle)} while away, ${b.conn_count} connections)`;
    rect.appendChild(title);
    svg.appendChild(rect);

    if (idleH > 0) {
      const iRect = document.createElementNS(svgNS, "rect");
      iRect.setAttribute("x", x.toFixed(1));
      iRect.setAttribute("y", String(height - padB - idleH));
      iRect.setAttribute("width", barW.toFixed(1));
      iRect.setAttribute("height", String(idleH));
      iRect.setAttribute("rx", "1.5");
      iRect.setAttribute("fill", "#f59e0b");
      svg.appendChild(iRect);
    }
  });

  const firstTs = new Date(buckets[0].bucket_start * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  const lastTs = new Date(buckets[buckets.length - 1].bucket_start * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  for (const [txt, xPos, anchor] of [
    [firstTs, padX, "start"],
    [`Peak ${formatBytes(maxBytes)}`, width / 2, "middle"],
    [lastTs, width - padX, "end"],
  ]) {
    const lbl = document.createElementNS(svgNS, "text");
    lbl.setAttribute("x", String(xPos));
    lbl.setAttribute("y", String(height - 5));
    lbl.setAttribute("fill", "#8b93a1");
    lbl.setAttribute("font-size", "10.5");
    lbl.setAttribute("text-anchor", anchor);
    lbl.textContent = txt;
    svg.appendChild(lbl);
  }

  container.appendChild(svg);
}
