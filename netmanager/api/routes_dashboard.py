"""Dashboard read routes: overview, apps, domains, alerts, and status."""

from __future__ import annotations

import time
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request

from netmanager.reporting.digest import build_digest_payload

router = APIRouter(prefix="/api", tags=["dashboard"])
ScopeType = Literal["apps", "browsers", "all"]


def _resolve_window(hours: int, since: int | None, until: int | None) -> tuple[int, int]:
    now = int(time.time())
    end = int(until) if until is not None else now
    if since is not None:
        start = int(since)
    else:
        clamped_hours = max(1, min(int(hours), 24 * 90))
        start = end - clamped_hours * 3600
    if start > end:
        start, end = end - 3600, end
    return start, end


@router.get("/status")
def get_status(request: Request) -> dict[str, Any]:
    state = request.app.state.ctx
    settings = state.store.get_settings()
    return {
        "bind": f"{state.config.host}:{state.config.port}",
        "capture": state.capture.status(),
        "deep_inspection": state.mitm.status(),
        "settings": settings,
    }


@router.get("/overview")
def get_overview(
    request: Request,
    hours: int = Query(default=24, ge=1, le=2160),
    since: int | None = Query(default=None),
    until: int | None = Query(default=None),
    scope: ScopeType = Query(default="apps"),
) -> dict[str, Any]:
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    start, end = _resolve_window(hours, since, until)
    overview = state.store.get_overview(start, end, scope=scope)
    digest = build_digest_payload(state.store, start, end, scope=scope)
    overview["headline"] = digest["headline"]
    overview["alerts"] = state.store.list_alerts(
        include_acknowledged=False, limit=30, scope=scope
    )
    return overview


@router.get("/apps")
def list_apps(
    request: Request,
    hours: int = Query(default=24, ge=1, le=2160),
    since: int | None = Query(default=None),
    until: int | None = Query(default=None),
    search: str = Query(default=""),
    scope: ScopeType = Query(default="apps"),
) -> dict[str, Any]:
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    start, end = _resolve_window(hours, since, until)
    return {
        "window": {"since": start, "until": end},
        "scope": scope,
        "apps": state.store.list_apps(start, end, search=search, scope=scope),
    }


@router.get("/apps/{app_id}")
def get_app_detail(
    app_id: int,
    request: Request,
    hours: int = Query(default=24, ge=1, le=2160),
    since: int | None = Query(default=None),
    until: int | None = Query(default=None),
) -> dict[str, Any]:
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    start, end = _resolve_window(hours, since, until)
    detail = state.store.get_app_detail(app_id, start, end)
    if not detail:
        raise HTTPException(status_code=404, detail="Application not found")
    detail["window"] = {"since": start, "until": end}
    return detail


@router.get("/domains")
def list_domains(
    request: Request,
    hours: int = Query(default=24, ge=1, le=2160),
    since: int | None = Query(default=None),
    until: int | None = Query(default=None),
    search: str = Query(default=""),
    scope: ScopeType = Query(default="apps"),
) -> dict[str, Any]:
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    start, end = _resolve_window(hours, since, until)
    return {
        "window": {"since": start, "until": end},
        "scope": scope,
        "domains": state.store.list_domains(start, end, search=search, scope=scope),
    }


@router.get("/domains/{domain_id}")
def get_domain_detail(
    domain_id: int,
    request: Request,
    hours: int = Query(default=24, ge=1, le=2160),
    since: int | None = Query(default=None),
    until: int | None = Query(default=None),
) -> dict[str, Any]:
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    start, end = _resolve_window(hours, since, until)
    detail = state.store.get_domain_detail(domain_id, start, end)
    if not detail:
        raise HTTPException(status_code=404, detail="Domain not found")
    detail["window"] = {"since": start, "until": end}
    return detail


@router.get("/alerts")
def list_alerts(
    request: Request,
    include_acknowledged: bool = Query(default=False),
    limit: int = Query(default=100, ge=1, le=500),
    scope: ScopeType = Query(default="apps"),
) -> dict[str, Any]:
    state = request.app.state.ctx
    state.rollup_worker.flush_now()
    return {
        "alerts": state.store.list_alerts(
            include_acknowledged=include_acknowledged, limit=limit, scope=scope
        )
    }
