"""FastAPI application factory with localhost hardening and clean lifecycle management."""

from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from netmanager.aggregator.rollup_worker import RollupWorker
from netmanager.api.routes_controls import router as controls_router
from netmanager.api.routes_dashboard import router as dashboard_router
from netmanager.capture.passive_engine import PassiveCaptureEngine
from netmanager.config import NetManagerConfig
from netmanager.db.store import RollupStore
from netmanager.inspector.mitm_manager import MitmManager
from netmanager.security import (
    LocalhostHardeningMiddleware,
    SessionTokenManager,
    build_allowed_hosts_and_origins,
)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


@dataclass
class AppContext:
    config: NetManagerConfig
    store: RollupStore
    rollup_worker: RollupWorker
    capture: PassiveCaptureEngine
    mitm: MitmManager
    token_manager: SessionTokenManager


def create_app(
    config: NetManagerConfig | None = None,
    *,
    session_token: str | None = None,
    extra_allowed_hosts: set[str] | None = None,
    extra_allowed_origins: set[str] | None = None,
) -> FastAPI:
    cfg = config or NetManagerConfig()
    cfg.ensure_directories()

    token_mgr = SessionTokenManager(token=session_token, token_file=cfg.token_file)
    store = RollupStore(cfg.db_path)
    rollup_worker = RollupWorker(
        store,
        bucket_seconds=cfg.bucket_seconds,
        flush_interval_seconds=cfg.flush_interval_seconds,
    )
    capture = PassiveCaptureEngine(
        rollup_worker,
        mode=cfg.capture_mode,
        idle_threshold_getter=lambda: store.get_settings().get("idle_threshold_seconds", 300),
    )
    mitm = MitmManager(cfg, api_token=token_mgr.token)

    ctx = AppContext(
        config=cfg,
        store=store,
        rollup_worker=rollup_worker,
        capture=capture,
        mitm=mitm,
        token_manager=token_mgr,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        token_mgr.write_token_file()
        rollup_worker.start()
        capture.start()
        try:
            yield
        finally:
            mitm.stop()
            capture.stop()
            rollup_worker.stop()
            store.close()
            token_mgr.cleanup_token_file()

    app = FastAPI(
        title="NetManager",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.ctx = ctx

    allowed_hosts, allowed_origins = build_allowed_hosts_and_origins(cfg.host, cfg.port)
    if extra_allowed_hosts:
        allowed_hosts |= set(extra_allowed_hosts)
    if extra_allowed_origins:
        allowed_origins |= set(extra_allowed_origins)

    app.add_middleware(
        LocalhostHardeningMiddleware,
        token_manager=token_mgr,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )

    app.include_router(dashboard_router)
    app.include_router(controls_router)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/")
    def index():
        return FileResponse(str(STATIC_DIR / "index.html"))

    return app
