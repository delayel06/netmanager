"""Headless mitmdump subprocess manager, bypass list editor, and Windows WinINET proxy lifecycle.

Safety invariants:
- mitmdump listens strictly on 127.0.0.1:<mitm_port>.
- Previous Windows HKCU WinINET proxy settings are backed up to data/runtime/proxy_backup.json
  before toggling on, and deterministically restored on stop(), atexit, or teardown.
"""

from __future__ import annotations

import atexit
import ctypes
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from netmanager.config import NetManagerConfig
from netmanager.inspector.ca_manager import CAManager

_INET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_INTERNET_OPTION_SETTINGS_CHANGED = 39
_INTERNET_OPTION_REFRESH = 37


def _notify_wininet_refresh() -> None:
    if sys.platform != "win32":
        return
    try:
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, _INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        wininet.InternetSetOptionW(0, _INTERNET_OPTION_REFRESH, 0, 0)
    except Exception:
        pass


class WinInetProxyController:
    """Safely toggles per-user Windows proxy to 127.0.0.1:<port> with backup & guaranteed restore."""

    def __init__(self, backup_file: Path) -> None:
        self.backup_file = Path(backup_file)

    def _read_current(self) -> dict[str, Any]:
        if sys.platform != "win32":
            return {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": ""}
        import winreg

        data: dict[str, Any] = {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": ""}
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_SETTINGS_KEY, 0, winreg.KEY_READ) as k:
            for name in ("ProxyEnable", "ProxyServer", "ProxyOverride"):
                try:
                    val, _ = winreg.QueryValueEx(k, name)
                    data[name] = val
                except FileNotFoundError:
                    pass
        return data

    def enable_loopback_proxy(self, host: str, port: int) -> None:
        if sys.platform != "win32":
            return
        import winreg

        # Save backup only if not already pointing to our proxy
        if not self.backup_file.exists():
            current = self._read_current()
            self.backup_file.parent.mkdir(parents=True, exist_ok=True)
            self.backup_file.write_text(json.dumps(current, indent=2), encoding="utf-8")

        proxy_addr = f"{host}:{port}"
        override = "localhost;127.0.0.1;<local>"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_SETTINGS_KEY, 0, winreg.KEY_WRITE) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, proxy_addr)
            winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, override)
        _notify_wininet_refresh()

    def restore(self) -> bool:
        if sys.platform != "win32":
            return False
        import winreg

        if not self.backup_file.exists():
            return False
        try:
            saved = json.loads(self.backup_file.read_text(encoding="utf-8"))
        except Exception:
            saved = {"ProxyEnable": 0, "ProxyServer": "", "ProxyOverride": ""}

        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, _INET_SETTINGS_KEY, 0, winreg.KEY_WRITE
            ) as k:
                winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, int(saved.get("ProxyEnable", 0)))
                winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, str(saved.get("ProxyServer", "")))
                winreg.SetValueEx(
                    k, "ProxyOverride", 0, winreg.REG_SZ, str(saved.get("ProxyOverride", ""))
                )
            _notify_wininet_refresh()
            self.backup_file.unlink(missing_ok=True)
            return True
        except Exception:
            return False


class MitmManager:
    """Controls the opt-in headless mitmdump Deep Inspection lifecycle."""

    def __init__(self, config: NetManagerConfig, api_token: str) -> None:
        self.config = config
        self.api_token = api_token
        self.ca_manager = CAManager(config.ca_dir)
        self.proxy_controller = WinInetProxyController(config.runtime_dir / "proxy_backup.json")
        self._lock = threading.Lock()
        self._proc: subprocess.Popen | None = None
        self._last_error: str = ""
        self._proxy_active: bool = False
        atexit.register(self.stop)

    def read_bypass_hosts(self) -> list[str]:
        self.config.ensure_directories()
        lines = self.config.bypass_hosts_path.read_text(encoding="utf-8").splitlines()
        return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]

    def write_bypass_hosts(self, patterns: list[str]) -> list[str]:
        cleaned: list[str] = []
        for raw in patterns:
            p = raw.strip()
            if not p or p.startswith("#"):
                continue
            # Validate regex syntax before saving
            try:
                re.compile(p)
            except re.error as exc:
                raise ValueError(f"Invalid bypass regex {p!r}: {exc}") from exc
            if p not in cleaned:
                cleaned.append(p)
        header = (
            "# NetManager Deep Inspection Bypass List (one regex per line)\n"
            "# Matched hosts pass through uninspected to preserve certificate pinning.\n"
        )
        self.config.bypass_hosts_path.write_text(
            header + "\n".join(cleaned) + "\n", encoding="utf-8"
        )
        return cleaned

    def add_bypass_domain(self, domain: str) -> list[str]:
        clean_dom = (domain or "").strip().lower()
        if not clean_dom:
            raise ValueError("Domain cannot be empty")
        escaped = re.escape(clean_dom)
        pattern = rf"^(.+\.)?{escaped}(:\d+)?$"
        current = self.read_bypass_hosts()
        if pattern not in current:
            current.append(pattern)
            return self.write_bypass_hosts(current)
        return current

    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def start(self, *, configure_system_proxy: bool = True, idle_threshold: int = 300) -> tuple[bool, str]:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return True, f"Deep inspection already running on {self.config.mitm_host}:{self.config.mitm_port}"

            mitmdump = self.ca_manager.find_mitmdump()
            if not mitmdump:
                self._last_error = (
                    "mitmproxy is not installed. Run: .\\.venv\\Scripts\\pip install -r requirements-deep.txt"
                )
                return False, self._last_error

            ok, ca_msg = self.ca_manager.ensure_ca_generated()
            if not ok:
                self._last_error = ca_msg
                return False, ca_msg

            addon_path = Path(__file__).resolve().parent / "mitm_addon.py"
            bypass_patterns = self.read_bypass_hosts()
            combined_ignore = "|".join(f"({p})" for p in bypass_patterns) if bypass_patterns else ""

            cmd = [
                mitmdump,
                "--listen-host",
                self.config.mitm_host,
                "--listen-port",
                str(self.config.mitm_port),
                "--set",
                f"confdir={self.config.ca_dir}",
                "--set",
                "flow_detail=0",
                "--set",
                "termlog_verbosity=error",
                "-s",
                str(addon_path),
            ]
            if combined_ignore:
                cmd.extend(["--ignore-hosts", combined_ignore])

            env = os.environ.copy()
            env["NETMANAGER_API_URL"] = f"http://{self.config.host}:{self.config.port}"
            env["NETMANAGER_API_TOKEN"] = self.api_token
            env["NETMANAGER_IDLE_SECONDS"] = str(idle_threshold)
            env["PYTHONPATH"] = str(self.config.project_root)

            try:
                self._proc = subprocess.Popen(
                    cmd,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                time.sleep(0.8)
                if self._proc.poll() is not None:
                    err = ""
                    if self._proc.stderr:
                        err = self._proc.stderr.read().decode("utf-8", errors="ignore").strip()
                    self._proc = None
                    self._last_error = f"mitmdump exited early: {err[:300]}"
                    return False, self._last_error
            except Exception as exc:
                self._proc = None
                self._last_error = f"Failed to start mitmdump: {exc}"
                return False, self._last_error

            if configure_system_proxy:
                self.proxy_controller.enable_loopback_proxy(
                    self.config.mitm_host, self.config.mitm_port
                )
                self._proxy_active = True

            self._last_error = ""
            ca_trusted = self.ca_manager.is_ca_trusted_in_windows()
            note = (
                f"Deep inspection active on {self.config.mitm_host}:{self.config.mitm_port}."
                if ca_trusted
                else (
                    f"Deep inspection listening on {self.config.mitm_host}:{self.config.mitm_port}. "
                    "Note: Local Root CA is not yet installed in CurrentUser\\Root — run scripts\\install_ca.ps1 to inspect HTTPS."
                )
            )
            return True, note

    def stop(self) -> tuple[bool, str]:
        with self._lock:
            if self._proc is not None:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=4.0)
                except Exception:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
                self._proc = None
            restored = self.proxy_controller.restore()
            self._proxy_active = False
            return True, (
                "Deep inspection stopped and Windows proxy restored."
                if restored
                else "Deep inspection stopped."
            )

    def status(self) -> dict[str, Any]:
        return {
            "running": self.is_running(),
            "listen_address": f"{self.config.mitm_host}:{self.config.mitm_port}",
            "system_proxy_active": self._proxy_active,
            "last_error": self._last_error,
            "ca": self.ca_manager.status(),
            "bypass_hosts_count": len(self.read_bypass_hosts()),
        }
