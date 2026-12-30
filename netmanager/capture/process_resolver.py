"""Process attribution and command-line sanitization via psutil."""

from __future__ import annotations

import os
import re
import threading
import time
from dataclasses import dataclass

import psutil

_SECRET_FLAG_RE = re.compile(
    r"(?i)(--?(?:token|api[-_]?key|secret|password|passwd|auth|bearer|key|cookie)[=\s]+)([^\s\"']+)"
)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
_LONG_SECRET_RE = re.compile(r"\b[A-Za-z0-9+/_-]{40,}\b")


def sanitize_cmdline(args: list[str] | str) -> str:
    """Redact potential credentials from process command lines before storing metadata."""
    raw = " ".join(args) if isinstance(args, list) else (args or "")
    raw = raw.strip()
    if not raw:
        return ""
    cleaned = _SECRET_FLAG_RE.sub(r"\1[REDACTED]", raw)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _LONG_SECRET_RE.sub("[REDACTED_TOKEN]", cleaned)
    if len(cleaned) > 240:
        cleaned = cleaned[:237] + "..."
    return cleaned


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    exe_path: str
    exe_name: str
    parent_exe_name: str
    sample_cmdline: str


class ProcessResolver:
    """Caches PID -> executable metadata to keep packet-path attribution fast."""

    def __init__(self, ttl_seconds: float = 60.0) -> None:
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._cache: dict[int, tuple[float, ProcessInfo]] = {}

    def resolve(self, pid: int | None) -> ProcessInfo:
        if pid is None or pid < 0:
            return ProcessInfo(-1, "unknown", "unknown", "", "")
        if pid == 0:
            return ProcessInfo(0, "system:idle", "System Idle", "", "")
        if pid == 4:
            return ProcessInfo(4, "system:kernel", "System", "", "")

        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(pid)
            if cached and (now - cached[0]) < self._ttl:
                return cached[1]

        info = self._inspect_pid(pid)
        with self._lock:
            if len(self._cache) > 4096:
                self._prune_locked(now)
            self._cache[pid] = (now, info)
        return info

    def _inspect_pid(self, pid: int) -> ProcessInfo:
        try:
            proc = psutil.Process(pid)
            name = proc.name() or f"pid_{pid}"
            try:
                exe = proc.exe() or name
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                exe = f"protected:{name.lower()}"
            try:
                cmdline = sanitize_cmdline(proc.cmdline())
            except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                cmdline = ""
            parent_name = ""
            try:
                parent = proc.parent()
                if parent is not None:
                    parent_name = parent.name() or ""
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                parent_name = ""

            norm_path = exe.lower() if exe else name.lower()
            exe_name = os.path.basename(exe) if os.path.sep in exe or "/" in exe else name
            return ProcessInfo(
                pid=pid,
                exe_path=norm_path,
                exe_name=exe_name,
                parent_exe_name=parent_name,
                sample_cmdline=cmdline,
            )
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return ProcessInfo(pid, f"exited:pid_{pid}", f"exited_{pid}", "", "")
        except Exception:
            return ProcessInfo(pid, f"unknown:pid_{pid}", f"unknown_{pid}", "", "")

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, (ts, _) in self._cache.items() if (now - ts) >= self._ttl]
        for k in expired:
            self._cache.pop(k, None)
