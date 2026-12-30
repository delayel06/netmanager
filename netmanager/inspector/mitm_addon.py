"""Headless mitmdump addon for NetManager opt-in Deep Inspection.

Privacy invariants:
- Inspects decrypted HTTP/HTTPS requests strictly in memory.
- Extracts ONLY content category, JSON/form key names, masked sensitive-data tags,
  byte totals, and query-stripped endpoint paths.
- Discards raw request/response bodies immediately; never writes bodies to disk.
- Pushes aggregated observations strictly to http://127.0.0.1:<port>/api/internal/ingest
  authenticated with the per-session bearer token.
"""

from __future__ import annotations

import json
import os
import queue
import threading
import time
import urllib.request
from typing import Any

import psutil

from netmanager.capture.idle_monitor import is_user_idle
from netmanager.capture.process_resolver import ProcessInfo, ProcessResolver
from netmanager.classifier.categories import classify_payload
from netmanager.classifier.sensitive_detector import SensitiveDetector
from netmanager.config import validate_loopback_url


def _resolve_client_process(peer_port: int, resolver: ProcessResolver) -> ProcessInfo:
    """Map local client ephemeral TCP port connected to 127.0.0.1:mitm_port -> ProcessInfo."""
    try:
        for conn in psutil.net_connections(kind="tcp"):
            if conn.laddr and conn.laddr.port == peer_port and conn.pid:
                return resolver.resolve(int(conn.pid))
    except Exception:
        pass
    return resolver.resolve(-1)


class NetManagerMitmAddon:
    def __init__(self) -> None:
        raw_url = os.environ.get("NETMANAGER_API_URL", "http://127.0.0.1:8765")
        self.api_url = validate_loopback_url(raw_url)
        self.api_token = os.environ.get("NETMANAGER_API_TOKEN", "")
        self.idle_threshold = float(os.environ.get("NETMANAGER_IDLE_SECONDS", "300"))
        self.resolver = ProcessResolver()
        self.detector = SensitiveDetector()
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=2048)
        self._stop = threading.Event()
        self._sender = threading.Thread(
            target=self._flush_loop, name="netmanager-mitm-ipc", daemon=True
        )
        self._sender.start()

    def done(self) -> None:
        self._stop.set()
        self._drain_batch()

    def response(self, flow: Any) -> None:
        """Called by mitmproxy after request+response complete; classifies in memory and drops bodies."""
        try:
            req = flow.request
            resp = flow.response
            host = (req.pretty_host or req.host or "").strip().lower()
            if not host or host in ("127.0.0.1", "localhost"):
                return

            peer_port = 0
            if getattr(flow, "client_conn", None) and flow.client_conn.peername:
                peer_port = int(flow.client_conn.peername[1])
            proc = _resolve_client_process(peer_port, self.resolver)

            headers = {k.lower(): v for k, v in req.headers.items()}
            raw_body = req.raw_content or b""
            # Decompress safely via mitmproxy's decoded content property if small
            try:
                body_for_scan = req.content if len(raw_body) <= 512 * 1024 else raw_body[: 512 * 1024]
            except Exception:
                body_for_scan = raw_body[: 512 * 1024]

            full_path = req.path or "/"
            path_only, _, query_str = full_path.partition("?")

            cls = classify_payload(
                domain=host,
                method=req.method or "GET",
                path=path_only,
                headers=headers,
                body=body_for_scan or b"",
                query_string=query_str,
                detector=self.detector,
            )

            bytes_out = len(raw_body) + sum(len(k) + len(v) + 4 for k, v in headers.items())
            bytes_in = len(resp.raw_content) if resp and resp.raw_content else 0

            obs = {
                "exe_path": proc.exe_path,
                "exe_name": proc.exe_name,
                "parent_exe_name": proc.parent_exe_name,
                "sample_cmdline": proc.sample_cmdline,
                "domain": host,
                "dest_port": int(req.port or (443 if req.scheme == "https" else 80)),
                "protocol": "TCP",
                "inspection_mode": "deep",
                "bytes_out": int(bytes_out),
                "bytes_in": int(bytes_in),
                "conn_increment": 1,
                "is_idle": is_user_idle(self.idle_threshold),
                "category": cls.category,
                "schema_keys": cls.schema_keys,
                "sensitive_tags": [f.tag for f in cls.sensitive_findings],
                "sensitive_samples": [
                    {"tag": f.tag, "preview": f.masked_preview, "location": f.location}
                    for f in cls.sensitive_findings
                ],
                "endpoint_label": cls.endpoint_label,
                "timestamp": time.time(),
            }
            try:
                self._queue.put_nowait(obs)
            except queue.Full:
                pass
        except Exception:
            pass

    def _flush_loop(self) -> None:
        while not self._stop.wait(1.5):
            self._drain_batch()

    def _drain_batch(self) -> None:
        batch: list[dict[str, Any]] = []
        while len(batch) < 100:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        if not batch or not self.api_token:
            return
        payload = json.dumps({"observations": batch}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.api_url}/api/internal/ingest",
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_token}",
                "Origin": self.api_url,
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=3.0):
                pass
        except Exception:
            pass


addons = [NetManagerMitmAddon()]
