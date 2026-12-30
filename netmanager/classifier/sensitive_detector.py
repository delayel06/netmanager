"""Local regex + entropy + machine-identity sensitive data detector.

Privacy invariant:
- Runs 100% in memory on Windows.
- Never returns or stores raw secrets; always returns masked previews and tag categories.
"""

from __future__ import annotations

import getpass
import math
import os
import re
import socket
import sys
from dataclasses import dataclass

import psutil

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-]{1,64})@([A-Za-z0-9.\-]{2,120}\.[A-Za-z]{2,24})\b")
_WIN_PATH_RE = re.compile(r"(?i)([A-Z]:\\Users\\[^\\/:*?\"<>|\r\n]{1,64}(?:\\[^\s\"'<>|]{0,120})?)")
_JWT_RE = re.compile(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})\b")
_API_KEY_PREFIX_RE = re.compile(
    r"\b((?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|xox[baprs]-[A-Za-z0-9\-]{16,}|sk-[A-Za-z0-9\-_]{20,})\b"
)
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_HWID_KEY_RE = re.compile(
    r"(?i)\b(?:machine_?id|device_?id|hwid|hardware_?id|machine_?guid|bios_?uuid|smbios|motherboard_?serial|disk_?serial|mac_?address|install_?id|client_?guid)\b"
)
_SECRET_KEY_VALUE_RE = re.compile(
    r'(?i)["\']?(?:api_?key|access_?token|refresh_?token|secret|client_?secret|private_?key|auth_?token|password)["\']?\s*[:=]\s*["\']?([A-Za-z0-9+/_.\-]{16,120})["\']?'
)
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

MAX_SCAN_CHARS = 128_000


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def mask_email(local: str, domain: str) -> str:
    head = local[0] if local else "*"
    return f"{head}***@{domain}"


def mask_secret(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:3]}****{value[-4:]}"


@dataclass(frozen=True)
class SensitiveFinding:
    tag: str
    masked_preview: str
    location: str  # "header" | "body" | "url" | "schema_key"


def _read_windows_machine_guid() -> str | None:
    if sys.platform != "win32":
        return None
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography"
        ) as key:
            val, _ = winreg.QueryValueEx(key, "MachineGuid")
            if isinstance(val, str) and len(val) >= 16:
                return val.strip().lower()
    except Exception:
        return None
    return None


def _read_local_macs() -> set[str]:
    macs: set[str] = set()
    try:
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.address and _MAC_RE.fullmatch(addr.address):
                    norm = addr.address.lower().replace("-", ":")
                    if norm != "00:00:00:00:00:00":
                        macs.add(norm)
    except Exception:
        pass
    return macs


class SensitiveDetector:
    """Detects sensitive outbound artifacts using local patterns, entropy, and host fingerprints."""

    def __init__(
        self,
        *,
        local_username: str | None = None,
        local_hostname: str | None = None,
        machine_guid: str | None = None,
        local_macs: set[str] | None = None,
    ) -> None:
        try:
            self.local_username = (local_username or getpass.getuser() or "").strip()
        except Exception:
            self.local_username = ""
        try:
            self.local_hostname = (local_hostname or socket.gethostname() or "").strip()
        except Exception:
            self.local_hostname = ""
        self.user_profile = os.environ.get("USERPROFILE", "").strip()
        self.machine_guid = (
            machine_guid.lower() if machine_guid else _read_windows_machine_guid()
        )
        self.local_macs = local_macs if local_macs is not None else _read_local_macs()

    def scan(
        self,
        *,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        schema_keys: list[str] | None = None,
        url_path: str = "",
    ) -> list[SensitiveFinding]:
        findings: list[SensitiveFinding] = []
        seen_tags: set[tuple[str, str]] = set()

        def add(tag: str, preview: str, location: str) -> None:
            key = (tag, location)
            if key not in seen_tags:
                seen_tags.add(key)
                findings.append(SensitiveFinding(tag=tag, masked_preview=preview, location=location))

        hdrs = {k.lower(): v for k, v in (headers or {}).items()}

        # 1. Sensitive HTTP headers (Authorization, Cookie, API-Key headers)
        auth_val = hdrs.get("authorization", "")
        if auth_val:
            if _JWT_RE.search(auth_val):
                add("jwt_token", "Authorization: Bearer eyJ****[JWT]", "header")
            elif auth_val.lower().startswith("bearer "):
                token = auth_val[7:].strip()
                add("api_key_or_bearer", f"Bearer {mask_secret(token)}", "header")
            elif auth_val.lower().startswith("basic "):
                add("api_key_or_bearer", "Basic ****", "header")
            else:
                add("api_key_or_bearer", f"Authorization: {mask_secret(auth_val)}", "header")

        if hdrs.get("cookie"):
            cookie_names = [
                part.split("=", 1)[0].strip()
                for part in hdrs["cookie"].split(";")
                if "=" in part
            ]
            preview = ", ".join(cookie_names[:5]) if cookie_names else "[cookies]"
            add("session_cookie", f"Cookie keys: {preview}", "header")

        for hk, hv in hdrs.items():
            if any(tok in hk for tok in ("api-key", "apikey", "x-token", "x-auth", "x-secret")):
                if hv:
                    add("api_key_or_bearer", f"{hk}: {mask_secret(hv)}", "header")

        # 2. Schema key hints for hardware IDs
        for key in schema_keys or []:
            leaf = key.rsplit(".", 1)[-1]
            if _HWID_KEY_RE.search(leaf):
                add("machine_hardware_id", f"Field '{key}' sent", "schema_key")

        # 3. Scan decoded text body (capped)
        text = ""
        if body:
            try:
                text = body[:MAX_SCAN_CHARS].decode("utf-8", errors="ignore")
            except Exception:
                text = ""
        if url_path and "?" in url_path:
            text = f"{url_path}\n{text}"

        if not text:
            return findings

        text_lower = text.lower()

        # Emails
        m_email = _EMAIL_RE.search(text)
        if m_email:
            add("email", mask_email(m_email.group(1), m_email.group(2)), "body")

        # Windows user paths / local username
        m_path = _WIN_PATH_RE.search(text)
        if m_path:
            add("windows_user_path", r"C:\Users\[USER]\...", "body")
        elif len(self.local_username) >= 4:
            # Word-boundary match for local Windows username to avoid short-string false positives
            user_pat = re.compile(rf"(?i)(?<![A-Za-z0-9_]){re.escape(self.local_username)}(?![A-Za-z0-9_])")
            if user_pat.search(text):
                add("windows_user_path", "Local Windows username referenced", "body")

        # Exact local machine fingerprint matches (MachineGuid, local MAC, hostname)
        if self.machine_guid and self.machine_guid in text_lower:
            add("machine_hardware_id", "Windows MachineGuid matched", "body")
        for mac in self.local_macs:
            if mac in text_lower or mac.replace(":", "-") in text_lower:
                add("machine_hardware_id", "Local MAC address matched", "body")
                break
        if len(self.local_hostname) >= 5 and self.local_hostname.lower() in text_lower:
            add("machine_hardware_id", "Local Windows hostname matched", "body")

        # JWTs in body
        m_jwt = _JWT_RE.search(text)
        if m_jwt:
            add("jwt_token", f"JWT {mask_secret(m_jwt.group(1))}", "body")

        # Known API key prefixes
        m_key = _API_KEY_PREFIX_RE.search(text)
        if m_key:
            add("api_key_or_bearer", f"Key {mask_secret(m_key.group(1))}", "body")

        # High-entropy secrets assigned to secret-like keys
        for m_sec in _SECRET_KEY_VALUE_RE.finditer(text):
            val = m_sec.group(1)
            if _UUID_RE.match(val):
                continue
            if len(val) >= 20 and shannon_entropy(val) >= 3.8:
                add("high_entropy_secret", f"Secret {mask_secret(val)}", "body")
                break

        return findings
