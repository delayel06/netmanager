"""Control, hygiene, deep-inspection, reporting, and internal loopback ingest routes."""

from __future__ import annotations

import time
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from netmanager.aggregator.rollup_worker import TrafficObservation
from netmanager.config import validate_loopback_url
from netmanager.reporting.digest import (
    build_digest_payload,
    render_markdown_report,
    save_report_file,
)
from netmanager.reporting.ollama_briefing import (
    build_safe_llm_context,
    discover_local_ai_models,
    generate_local_ollama_briefing,
)

router = APIRouter(prefix="/api", tags=["controls"])


class TrustPairRequest(BaseModel):
    app_id: int
    domain_id: int
    trust_status: Literal["unreviewed", "expected", "flagged"]
    notes: str = Field(default="", max_length=240)


class SettingsUpdateRequest(BaseModel):
    retention_days: int | None = Field(default=None, ge=1, le=365)
    idle_threshold_seconds: int | None = Field(default=None, ge=30, le=3600)
    upload_spike_multiplier: float | None = Field(default=None, ge=1.5, le=20.0)
    upload_spike_min_bytes: int | None = Field(default=None, ge=1024, le=1024 * 1024 * 1024)
    ollama_enabled: bool | None = None
    ollama_url: str | None = None
    ollama_model: str | None = Field(default=None, min_length=1, max_length=120)
    log_browsers: bool | None = None
    browser_exes: list[str] | None = None


class PurgeRequest(BaseModel):
    confirm: bool = False


class DeepToggleRequest(BaseModel):
    enabled: bool
    configure_system_proxy: bool = True


class BypassListRequest(BaseModel):
    patterns: list[str]


class BypassDomainRequest(BaseModel):
    domain: str = Field(min_length=1, max_length=255)


class ReportExportRequest(BaseModel):
    format: Literal["markdown", "json"] = "markdown"
    hours: int = Field(default=24, ge=1, le=2160)
    since: int | None = None
    until: int | None = None
    save_to_disk: bool = True


class OllamaBriefingRequest(BaseModel):
    hours: int = Field(default=24, ge=1, le=2160)
    since: int | None = None
    until: int | None = None
    model: str | None = Field(default=None, min_length=1, max_length=120)
    url: str | None = None


class IngestObservationItem(BaseModel):
    exe_path: str
    exe_name: str
    parent_exe_name: str = ""
    sample_cmdline: str = ""
    domain: str
    dest_port: int = Field(ge=1, le=65535)
    protocol: str = "TCP"
    inspection_mode: Literal["passive", "deep"] = "deep"
    bytes_out: int = Field(default=0, ge=0)
    bytes_in: int = Field(default=0, ge=0)
    conn_increment: int = Field(default=1, ge=0)
    is_idle: bool = False
    category: str = ""
    schema_keys: list[str] = Field(default_factory=list)
    sensitive_tags: list[str] = Field(default_factory=list)
    sensitive_samples: list[dict[str, str]] = Field(default_factory=list)
    endpoint_label: str = ""
    timestamp: float | None = None


class InternalIngestRequest(BaseModel):
    observations: list[IngestObservationItem] = Field(max_length=500)


def _window(hours: int, since: int | None, until: int | None) -> tuple[int, int]:
    now = int(time.time())
    end = int(until) if until is not None else now
    start = int(since) if since is not None else end - max(1, min(hours, 2160)) * 3600
    if start > end:
        start = end - 3600
    return start, end


# --- Alerts & Noise Hygiene ---


@router.post("/alerts/{alert_id}/ack")
def ack_alert(alert_id: int, request: Request) -> dict[str, Any]:
    ok = request.app.state.ctx.store.acknowledge_alert(alert_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"ok": True}


@router.post("/alerts/ack-all")
def ack_all_alerts(request: Request) -> dict[str, Any]:
    count = request.app.state.ctx.store.acknowledge_all_alerts()
    return {"ok": True, "acknowledged": count}


@router.get("/trust")
def list_trusted_pairs(request: Request) -> dict[str, Any]:
    return {"pairs": request.app.state.ctx.store.list_trusted_pairs()}


@router.post("/trust")
def update_pair_trust(body: TrustPairRequest, request: Request) -> dict[str, Any]:
    request.app.state.ctx.store.set_pair_trust(
        body.app_id, body.domain_id, body.trust_status, body.notes
    )
    return {"ok": True, "trust_status": body.trust_status}


# --- Settings & Data Purge ---


@router.get("/settings")
def get_settings(request: Request) -> dict[str, Any]:
    return {"settings": request.app.state.ctx.store.get_settings()}


@router.post("/settings")
def update_settings(body: SettingsUpdateRequest, request: Request) -> dict[str, Any]:
    updates = body.model_dump(exclude_none=True)
    if "ollama_url" in updates:
        try:
            updates["ollama_url"] = validate_loopback_url(updates["ollama_url"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if "browser_exes" in updates:
        updates["browser_exes"] = sorted(
            {str(x).strip().lower() for x in updates["browser_exes"] if str(x).strip()}
        )
    state = request.app.state.ctx
    settings = state.store.update_settings(updates)
    state.rollup_worker.invalidate_filter_cache()
    return {"ok": True, "settings": settings}


@router.post("/browsers/purge")
def purge_browser_data(request: Request) -> dict[str, Any]:
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    stats = state.store.purge_browser_data()
    return {
        "ok": True,
        **stats,
        "message": f"Cleared {stats['apps_deleted']} browser app record(s) and {stats['domains_cleaned']} browser-only domain(s).",
    }


@router.post("/checkpoint/mark")
def mark_checkpoint(request: Request) -> dict[str, Any]:
    """Mark the current exact second; subsequent checkpoint queries show ONLY new outbound activity."""
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    cp = state.store.create_checkpoint()
    return {"ok": True, **cp}


@router.post("/checkpoint/clear")
def clear_checkpoint(request: Request) -> dict[str, Any]:
    state = request.app.state.ctx
    state.store.clear_checkpoint()
    return {"ok": True}


@router.post("/purge")
def purge_all_data(body: PurgeRequest, request: Request) -> dict[str, Any]:
    if not body.confirm:
        raise HTTPException(status_code=400, detail="Explicit confirmation required to purge data.")
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    state.store.purge_all_data()
    return {"ok": True, "message": "All local traffic rollups, baselines, and alerts have been purged."}


# --- Phase 2: Opt-In Deep Inspection Controls ---


@router.post("/deep/toggle")
def toggle_deep_inspection(body: DeepToggleRequest, request: Request) -> dict[str, Any]:
    state = request.app.state.ctx
    settings = state.store.get_settings()
    if body.enabled:
        ok, msg = state.mitm.start(
            configure_system_proxy=body.configure_system_proxy,
            idle_threshold=int(settings.get("idle_threshold_seconds", 300)),
        )
        if not ok:
            raise HTTPException(status_code=400, detail=msg)
        state.store.update_settings({"deep_inspection_enabled": True})
    else:
        ok, msg = state.mitm.stop()
        state.store.update_settings({"deep_inspection_enabled": False})
    return {"ok": ok, "message": msg, "deep_inspection": state.mitm.status()}


@router.get("/deep/bypass")
def get_bypass_hosts(request: Request) -> dict[str, Any]:
    state = request.app.state.ctx
    return {
        "path": str(state.config.bypass_hosts_path),
        "patterns": state.mitm.read_bypass_hosts(),
    }


@router.post("/deep/bypass")
def save_bypass_hosts(body: BypassListRequest, request: Request) -> dict[str, Any]:
    state = request.app.state.ctx
    try:
        saved = state.mitm.write_bypass_hosts(body.patterns)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    restart_note = ""
    if state.mitm.is_running():
        settings = state.store.get_settings()
        state.mitm.stop()
        ok, msg = state.mitm.start(
            configure_system_proxy=True,
            idle_threshold=int(settings.get("idle_threshold_seconds", 300)),
        )
        restart_note = msg if ok else f"Saved, but restart failed: {msg}"
    return {"ok": True, "patterns": saved, "note": restart_note}


@router.post("/deep/bypass/add-domain")
def add_bypass_domain(body: BypassDomainRequest, request: Request) -> dict[str, Any]:
    state = request.app.state.ctx
    try:
        saved = state.mitm.add_bypass_domain(body.domain)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "patterns": saved}


# --- Phase 3: Deterministic Digest & Optional Local Ollama Briefing ---


@router.get("/reports/digest")
def get_digest(
    request: Request,
    hours: int = Query(default=24, ge=1, le=2160),
    since: int | None = Query(default=None),
    until: int | None = Query(default=None),
) -> dict[str, Any]:
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    start, end = _window(hours, since, until)
    digest = build_digest_payload(state.store, start, end)
    return {
        "digest": digest,
        "markdown": render_markdown_report(digest),
    }


@router.post("/reports/export")
def export_report(body: ReportExportRequest, request: Request) -> dict[str, Any]:
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    start, end = _window(body.hours, body.since, body.until)
    digest = build_digest_payload(state.store, start, end)
    content: str | dict[str, Any] = (
        render_markdown_report(digest) if body.format == "markdown" else digest
    )
    saved_path = ""
    if body.save_to_disk:
        out = save_report_file(state.config.reports_dir, body.format, content)
        saved_path = str(out)
    return {
        "ok": True,
        "format": body.format,
        "saved_path": saved_path,
        "content": content,
    }


@router.get("/ai/models")
def get_local_ai_models(
    request: Request,
    url: str | None = Query(default=None),
) -> dict[str, Any]:
    state = request.app.state.ctx
    settings = state.store.get_settings()
    target_url = url or str(settings.get("ollama_url", "http://127.0.0.1:11434"))
    try:
        safe_url = validate_loopback_url(target_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return discover_local_ai_models(safe_url)


@router.get("/ai/preview")
def get_local_ai_preview(
    request: Request,
    hours: int = Query(default=24, ge=1, le=2160),
    since: int | None = Query(default=None),
    until: int | None = Query(default=None),
) -> dict[str, Any]:
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    start, end = _window(hours, since, until)
    digest = build_digest_payload(state.store, start, end)
    return {"context": build_safe_llm_context(digest)}


@router.post("/reports/ollama-briefing")
def run_ollama_briefing(body: OllamaBriefingRequest, request: Request) -> dict[str, Any]:
    state = request.app.state.ctx
    settings = state.store.get_settings()
    if not settings.get("ollama_enabled", False):
        raise HTTPException(
            status_code=403,
            detail="Local AI briefing is off by default. Enable it in Protection & AI first.",
        )
    target_url = body.url or str(settings.get("ollama_url", "http://127.0.0.1:11434"))
    try:
        safe_url = validate_loopback_url(target_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    target_model = body.model or str(settings.get("ollama_model", "llama3.2"))
    state.rollup_worker.flush_now()
    start, end = _window(body.hours, body.since, body.until)
    digest = build_digest_payload(state.store, start, end)
    result = generate_local_ollama_briefing(
        digest,
        ollama_url=safe_url,
        model=target_model,
    )
    if not result["ok"]:
        raise HTTPException(status_code=502, detail=result["error"])
    return result


# --- Internal Loopback Ingest (used by mitm_addon.py) ---


@router.post("/internal/ingest")
def internal_ingest(body: InternalIngestRequest, request: Request) -> dict[str, Any]:
    state = request.app.state.ctx
    for item in body.observations:
        state.rollup_worker.observe(
            TrafficObservation(
                exe_path=item.exe_path,
                exe_name=item.exe_name,
                parent_exe_name=item.parent_exe_name,
                sample_cmdline=item.sample_cmdline,
                domain=item.domain,
                dest_port=item.dest_port,
                protocol=item.protocol,
                inspection_mode=item.inspection_mode,
                bytes_out=item.bytes_out,
                bytes_in=item.bytes_in,
                conn_increment=item.conn_increment,
                is_idle=item.is_idle,
                category=item.category,
                schema_keys=item.schema_keys[:100],
                sensitive_tags=item.sensitive_tags[:20],
                sensitive_samples=item.sensitive_samples[:10],
                endpoint_label=item.endpoint_label[:180],
                timestamp=item.timestamp,
            )
        )
    return {"ok": True, "accepted": len(body.observations)}
