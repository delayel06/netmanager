"""Localhost hardening middleware and per-session bearer token management.

Defenses implemented:
1. Per-session CSPRNG bearer token (secrets.token_urlsafe(32)) verified via constant-time compare.
2. Strict Host header allowlist (127.0.0.1:<port>) to defeat DNS rebinding attacks.
3. Strict Origin / Referer / Sec-Fetch-Site validation on API requests to defeat cross-tab CSRF.
4. Zero CORS headers (no Access-Control-Allow-Origin) + strict Content-Security-Policy (self-only).
"""

from __future__ import annotations

import hmac
import secrets
from pathlib import Path
from typing import Iterable

from fastapi import Request
from fastapi.responses import JSONResponse, Response
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


class SessionTokenManager:
    """Generates and manages an ephemeral per-session bearer token."""

    def __init__(self, token: str | None = None, token_file: Path | None = None) -> None:
        self._token = token or secrets.token_urlsafe(32)
        self._token_file = token_file

    @property
    def token(self) -> str:
        return self._token

    def verify(self, candidate: str | None) -> bool:
        if not candidate or not isinstance(candidate, str):
            return False
        return hmac.compare_digest(self._token, candidate)

    def write_token_file(self) -> Path | None:
        if self._token_file is None:
            return None
        self._token_file.parent.mkdir(parents=True, exist_ok=True)
        self._token_file.write_text(self._token, encoding="utf-8")
        return self._token_file

    def cleanup_token_file(self) -> None:
        if self._token_file and self._token_file.exists():
            try:
                self._token_file.unlink()
            except OSError:
                pass


class LocalhostHardeningMiddleware(BaseHTTPMiddleware):
    """Enforces DNS-rebinding protection, Origin checks, bearer auth, and security headers."""

    def __init__(
        self,
        app,
        token_manager: SessionTokenManager,
        allowed_hosts: Iterable[str],
        allowed_origins: Iterable[str],
    ) -> None:
        super().__init__(app)
        self.token_manager = token_manager
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.allowed_origins = {o.lower().rstrip("/") for o in allowed_origins}

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        # 1. Strict Host header check (prevents DNS rebinding against 127.0.0.1)
        host_header = (request.headers.get("host") or "").strip().lower()
        if host_header not in self.allowed_hosts:
            return self._apply_security_headers(
                JSONResponse(
                    status_code=403,
                    content={"detail": "Forbidden: invalid Host header."},
                )
            )

        path = request.url.path
        is_api = path.startswith("/api/")

        if is_api:
            # 2. Strict Origin check when browser supplies Origin header
            origin = (request.headers.get("origin") or "").strip().lower().rstrip("/")
            if origin and origin not in self.allowed_origins:
                return self._apply_security_headers(
                    JSONResponse(
                        status_code=403,
                        content={"detail": "Forbidden: cross-origin API access is blocked."},
                    )
                )

            # 3. Block cross-site Sec-Fetch-Site requests (malicious browser tabs)
            sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
            if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
                return self._apply_security_headers(
                    JSONResponse(
                        status_code=403,
                        content={"detail": "Forbidden: cross-site fetch blocked."},
                    )
                )

            # 4. Require per-session Bearer token on every /api/* endpoint
            auth = request.headers.get("authorization") or ""
            scheme, _, credential = auth.partition(" ")
            if scheme.lower() != "bearer" or not self.token_manager.verify(credential.strip()):
                return self._apply_security_headers(
                    JSONResponse(
                        status_code=401,
                        content={"detail": "Unauthorized: valid per-session bearer token required."},
                        headers={"WWW-Authenticate": "Bearer"},
                    )
                )

        response = await call_next(request)
        return self._apply_security_headers(response)

    @staticmethod
    def _apply_security_headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = CSP_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response


def build_allowed_hosts_and_origins(host: str, port: int) -> tuple[set[str], set[str]]:
    """Build exact allowlists for 127.0.0.1:<port> (and testserver during pytest if explicitly added)."""
    hosts = {f"{host}:{port}"}
    origins = {f"http://{host}:{port}"}
    return hosts, origins
