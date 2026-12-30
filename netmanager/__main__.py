"""CLI entrypoint for NetManager (loopback-only FastAPI + passive capture engine)."""

from __future__ import annotations

import argparse
import os
import secrets
import signal
import sys
import webbrowser
from pathlib import Path

import uvicorn

from netmanager.api.app import create_app
from netmanager.config import (
    DEFAULT_API_PORT,
    DEFAULT_MITM_PORT,
    LOOPBACK_HOST,
    NetManagerConfig,
)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="NetManager: 100% local Windows outbound traffic aggregator & intelligence dashboard."
    )
    parser.add_argument("--port", type=int, default=DEFAULT_API_PORT, help="Loopback API/UI port (default: 8765)")
    parser.add_argument("--mitm-port", type=int, default=DEFAULT_MITM_PORT, help="Loopback mitmdump port (default: 8899)")
    parser.add_argument(
        "--capture-mode",
        choices=("auto", "windivert", "psutil", "none"),
        default="auto",
        help="Capture mode: auto (WinDivert if admin else psutil), windivert, psutil, or none",
    )
    parser.add_argument("--data-dir", type=str, default=None, help="Optional override for local data directory")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the dashboard tab")
    args = parser.parse_args()

    cfg = NetManagerConfig(
        data_dir=Path(args.data_dir) if args.data_dir else None,
        host=LOOPBACK_HOST,
        port=args.port,
        mitm_host=LOOPBACK_HOST,
        mitm_port=args.mitm_port,
        capture_mode=args.capture_mode,
    )
    cfg.ensure_directories()

    # Write PID file so stop.ps1 can terminate cleanly
    cfg.pid_file.write_text(str(os.getpid()), encoding="utf-8")

    session_token = secrets.token_urlsafe(32)
    app = create_app(cfg, session_token=session_token)
    dashboard_url = f"http://{cfg.host}:{cfg.port}/#token={session_token}"

    print("=" * 72)
    print("  NetManager — 100% Local Outbound Traffic Intelligence Dashboard")
    print("=" * 72)
    print(f"  Bind address : http://{cfg.host}:{cfg.port} (loopback-only)")
    print(f"  Capture mode : {cfg.capture_mode}")
    print(f"  Database     : {cfg.db_path}")
    print(f"  Dashboard URL: {dashboard_url}")
    print("  Press Ctrl+C (or run .\\scripts\\stop.ps1) for clean shutdown.")
    print("=" * 72, flush=True)

    if not args.no_browser:
        try:
            webbrowser.open(dashboard_url)
        except Exception:
            pass

    def _cleanup_pid(*_args):
        try:
            cfg.pid_file.unlink(missing_ok=True)
        except OSError:
            pass

    signal.signal(signal.SIGTERM, lambda s, f: (_cleanup_pid(), sys.exit(0)))

    try:
        uvicorn.run(
            app,
            host=LOOPBACK_HOST,
            port=cfg.port,
            log_level="warning",
            access_log=False,
        )
    finally:
        _cleanup_pid()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
