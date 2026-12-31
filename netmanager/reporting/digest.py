"""Deterministic plain-English digest and Markdown/JSON report exporter (zero AI required)."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from netmanager.aggregator.anomaly_engine import format_bytes
from netmanager.db.store import RollupStore


def _fmt_utc(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def build_digest_payload(
    store: RollupStore, since: int, until: int, scope: str = "apps"
) -> dict[str, Any]:
    """Assemble a complete structured plain-English intelligence report from SQLite rollups."""
    overview = store.get_overview(since, until, scope=scope)
    apps = store.list_apps(since, until, scope=scope)
    domains = store.list_domains(since, until, scope=scope)
    alerts = store.list_alerts(include_acknowledged=False, limit=50, scope=scope)

    # Enrich top 15 apps with domain/key summaries for plain-English narratives
    app_narratives: list[dict[str, Any]] = []
    for app in apps[:15]:
        detail = store.get_app_detail(app["id"], since, until)
        if not detail:
            continue
        top_doms = [d["domain"] for d in detail["domains"][:5]]
        all_keys: list[str] = []
        for d in detail["domains"]:
            for k in d["schema_keys"]:
                if k not in all_keys and len(all_keys) < 20:
                    all_keys.append(k)
        cats = detail["summary"]["categories"]
        top_cats = [k for k, _ in sorted(cats.items(), key=lambda kv: kv[1], reverse=True)[:3]]
        sens = list(detail["summary"]["sensitive_tags"].keys())

        sentence = (
            f"{app['exe_name']} contacted {app['unique_domains']} domain(s), "
            f"uploaded {format_bytes(app['bytes_out'])} across {app['conn_count']} connection(s)"
        )
        if top_cats:
            sentence += f" ({', '.join(top_cats)})"
        if sens:
            sentence += f", and triggered sensitive tags: {', '.join(sens)}"
        if top_doms:
            sentence += f" — top destinations: {', '.join(top_doms[:3])}"
        sentence += "."

        app_narratives.append(
            {
                "app_id": app["id"],
                "exe_name": app["exe_name"],
                "exe_path": app["exe_path"],
                "bytes_out": app["bytes_out"],
                "bytes_in": app["bytes_in"],
                "conn_count": app["conn_count"],
                "unique_domains": app["unique_domains"],
                "top_domains": top_doms,
                "categories": cats,
                "sensitive_tags": detail["summary"]["sensitive_tags"],
                "observed_schema_keys": all_keys,
                "narrative": sentence,
            }
        )

    totals = overview["totals"]
    headline = (
        f"Observed {totals['active_apps']} application(s) contacting {totals['unique_domains']} unique domain(s) "
        f"between {_fmt_utc(since)} and {_fmt_utc(until)}: {format_bytes(totals['bytes_out'])} uploaded, "
        f"{format_bytes(totals['bytes_in'])} downloaded, {format_bytes(totals['idle_bytes_out'])} sent while idle, "
        f"and {totals['unacknowledged_alerts']} open attention item(s)."
    )

    return {
        "generated_at": int(time.time()),
        "window": {
            "since": since,
            "until": until,
            "since_utc": _fmt_utc(since),
            "until_utc": _fmt_utc(until),
        },
        "headline": headline,
        "totals": totals,
        "categories": overview["categories"],
        "sensitive_tags": overview["sensitive_tags"],
        "attention_needed": [
            {
                "severity": a["severity"],
                "type": a["alert_type"],
                "title": a["title"],
                "summary": a["summary"],
                "app": a.get("exe_name") or "",
                "domain": a.get("domain") or "",
                "created_utc": _fmt_utc(a["created_at"]),
            }
            for a in alerts[:25]
        ],
        "app_summaries": app_narratives,
        "top_domains": [
            {
                "domain": d["domain"],
                "app_count": d["app_count"],
                "bytes_out": d["bytes_out"],
                "conn_count": d["conn_count"],
                "inspection_modes": d["inspection_modes"],
            }
            for d in domains[:15]
        ],
    }


def render_markdown_report(digest: dict[str, Any]) -> str:
    """Render a scannable, human-readable Markdown daily report."""
    t = digest["totals"]
    w = digest["window"]
    lines = [
        "# NetManager Outbound Traffic Digest",
        "",
        f"**Window:** {w['since_utc']} → {w['until_utc']}  ",
        f"**Generated:** {_fmt_utc(digest['generated_at'])}",
        "",
        "## Executive Summary",
        "",
        digest["headline"],
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Active Applications | {t['active_apps']} |",
        f"| Unique Domains Contacted | {t['unique_domains']} |",
        f"| Total Outbound Volume | {format_bytes(t['bytes_out'])} |",
        f"| Total Inbound Volume | {format_bytes(t['bytes_in'])} |",
        f"| Outbound While PC Idle | {format_bytes(t['idle_bytes_out'])} |",
        f"| Open Attention Items | {t['unacknowledged_alerts']} |",
        "",
    ]

    lines.append("## Attention Needed")
    lines.append("")
    if digest["attention_needed"]:
        for al in digest["attention_needed"]:
            badge = al["severity"].upper()
            lines.append(f"- **[{badge}] {al['title']}** — {al['summary']} *({al['created_utc']})*")
    else:
        lines.append("- No unacknowledged anomalies or sensitive-data alerts in this window.")
    lines.append("")

    lines.append("## Outbound Data Categories")
    lines.append("")
    if digest["categories"]:
        for cat, cnt in digest["categories"].items():
            lines.append(f"- **{cat}:** {cnt} classified observation(s)")
    else:
        lines.append("- No classified observations yet.")
    lines.append("")

    if digest["sensitive_tags"]:
        lines.append("## Sensitive Data Tags Triggered (Values Masked)")
        lines.append("")
        for tag, cnt in digest["sensitive_tags"].items():
            lines.append(f"- `{tag}`: {cnt} hit(s)")
        lines.append("")

    lines.append("## Application Breakdown")
    lines.append("")
    if digest["app_summaries"]:
        for app in digest["app_summaries"]:
            lines.append(f"### {app['exe_name']}")
            lines.append(f"- {app['narrative']}")
            if app["observed_schema_keys"]:
                keys_preview = ", ".join(f"`{k}`" for k in app["observed_schema_keys"][:15])
                lines.append(f"- **Observed Payload Field Names:** {keys_preview}")
            lines.append("")
    else:
        lines.append("_No outbound application activity recorded in this window._")
        lines.append("")

    lines.append("## Top Domains Contacted")
    lines.append("")
    if digest["top_domains"]:
        lines.append("| Domain | Local Apps | Outbound | Connections | Inspection |")
        lines.append("| :--- | ---: | ---: | ---: | :--- |")
        for d in digest["top_domains"]:
            modes = ", ".join(d["inspection_modes"]) or "passive"
            lines.append(
                f"| `{d['domain']}` | {d['app_count']} | {format_bytes(d['bytes_out'])} | {d['conn_count']} | {modes} |"
            )
    else:
        lines.append("_No domains recorded in this window._")
    lines.append("")
    return "\n".join(lines)


def save_report_file(reports_dir: Path, fmt: str, content: str | dict[str, Any]) -> Path:
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
    ext = "md" if fmt == "markdown" else "json"
    out_path = reports_dir / f"netmanager_digest_{stamp}.{ext}"
    if isinstance(content, dict):
        out_path.write_text(json.dumps(content, indent=2), encoding="utf-8")
    else:
        out_path.write_text(content, encoding="utf-8")
    return out_path
