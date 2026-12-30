"""Hardened local-only configuration for NetManager.

Strict privacy & security invariants:
- All listeners bind exclusively to 127.0.0.1 (never 0.0.0.0 or LAN IPs).
- Optional Ollama endpoint is strictly validated to loopback (127.0.0.1 / localhost).
- Zero external API calls or remote assets.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

LOOPBACK_HOST = "127.0.0.1"
DEFAULT_API_PORT = 8765
DEFAULT_MITM_PORT = 8899
DEFAULT_BUCKET_SECONDS = 900  # 15-minute rollups
DEFAULT_FLUSH_INTERVAL = 3.0
DEFAULT_RETENTION_DAYS = 30
DEFAULT_IDLE_THRESHOLD_SECONDS = 300  # 5 minutes without user input
DEFAULT_UPLOAD_SPIKE_MULTIPLIER = 3.0
DEFAULT_UPLOAD_SPIKE_MIN_BYTES = 5 * 1024 * 1024  # 5 MB floor to avoid noisy spikes
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "llama3.2"

# Starter certificate-pinning & system-critical bypass patterns for Deep Mode (regex for mitmdump --ignore-hosts)
DEFAULT_BYPASS_HOSTS: list[str] = [
    r"^(.+\.)?windowsupdate\.com(:443)?$",
    r"^(.+\.)?update\.microsoft\.com(:443)?$",
    r"^(.+\.)?windows\.com(:443)?$",
    r"^(.+\.)?digicert\.com(:443)?$",
    r"^(.+\.)?ocsp\..+(:443)?$",
    r"^(.+\.)?crl\..+(:443)?$",
    r"^(.+\.)?steampowered\.com(:443)?$",
    r"^(.+\.)?steamstatic\.com(:443)?$",
    r"^(.+\.)?discord\.gg(:443)?$",
    r"^(.+\.)?discord\.media(:443)?$",
    r"^(.+\.)?apple\.com(:443)?$",
    r"^(.+\.)?icloud\.com(:443)?$",
    r"^127\.0\.0\.1(:\d+)?$",
    r"^localhost(:\d+)?$",
]


def ensure_loopback_host(host: str) -> str:
    """Refuse any bind address that is not strictly 127.0.0.1."""
    cleaned = (host or "").strip()
    if cleaned != LOOPBACK_HOST:
        raise ValueError(
            f"Refusing non-loopback bind host {cleaned!r}. NetManager binds strictly to {LOOPBACK_HOST}."
        )
    return cleaned


def validate_loopback_url(url: str) -> str:
    """Ensure optional local endpoints (e.g., Ollama) resolve strictly to loopback."""
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    hostname = (parsed.hostname or "").strip().lower()
    if hostname == "localhost":
        return url.rstrip("/")
    try:
        addr = ipaddress.ip_address(hostname)
        if addr.is_loopback:
            return url.rstrip("/")
    except ValueError:
        pass
    raise ValueError(
        f"Refusing non-loopback endpoint {url!r}. Only 127.0.0.1 / localhost is permitted."
    )


@dataclass
class NetManagerConfig:
    project_root: Path = field(default_factory=lambda: Path(__file__).resolve().parent.parent)
    data_dir: Path | None = None
    host: str = LOOPBACK_HOST
    port: int = DEFAULT_API_PORT
    mitm_host: str = LOOPBACK_HOST
    mitm_port: int = DEFAULT_MITM_PORT
    bucket_seconds: int = DEFAULT_BUCKET_SECONDS
    flush_interval_seconds: float = DEFAULT_FLUSH_INTERVAL
    capture_mode: str = "auto"  # "auto" | "windivert" | "psutil" | "none"

    def __post_init__(self) -> None:
        self.host = ensure_loopback_host(self.host)
        self.mitm_host = ensure_loopback_host(self.mitm_host)
        if not (1024 <= self.port <= 65535):
            raise ValueError(f"Invalid API port: {self.port}")
        if not (1024 <= self.mitm_port <= 65535) or self.mitm_port == self.port:
            raise ValueError(f"Invalid mitm port: {self.mitm_port}")
        if self.data_dir is None:
            env_dir = os.environ.get("NETMANAGER_DATA_DIR")
            self.data_dir = Path(env_dir) if env_dir else (self.project_root / "data")
        self.data_dir = Path(self.data_dir).resolve()

    @property
    def db_path(self) -> Path:
        return self.data_dir / "netmanager.db"

    @property
    def ca_dir(self) -> Path:
        return self.data_dir / "ca"

    @property
    def config_dir(self) -> Path:
        return self.data_dir / "config"

    @property
    def bypass_hosts_path(self) -> Path:
        return self.config_dir / "bypass_hosts.txt"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def runtime_dir(self) -> Path:
        return self.data_dir / "runtime"

    @property
    def token_file(self) -> Path:
        return self.runtime_dir / "session.token"

    @property
    def pid_file(self) -> Path:
        return self.runtime_dir / "netmanager.pid"

    def ensure_directories(self) -> None:
        for d in (
            self.data_dir,
            self.ca_dir,
            self.config_dir,
            self.reports_dir,
            self.runtime_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
        if not self.bypass_hosts_path.exists():
            header = (
                "# NetManager Deep Inspection Bypass List (one regex per line)\n"
                "# Matched hosts pass through uninspected to preserve certificate pinning.\n"
            )
            self.bypass_hosts_path.write_text(
                header + "\n".join(DEFAULT_BYPASS_HOSTS) + "\n",
                encoding="utf-8",
            )
