"""Pure-Python passive DNS, TLS ClientHello SNI, and plaintext HTTP parsers.

Zero external network lookups:
- Domain eTLD+1 extraction uses tldextract with suffix_list_urls=() (bundled offline PSL only).
- IP-to-domain correlation is strictly passive (observed DNS responses + local Windows DNS cache).
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
import time
from dataclasses import dataclass

import tldextract

# Strictly offline PSL extractor (never makes HTTP requests)
_OFFLINE_TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def is_external_ip(ip_str: str) -> bool:
    """Return True if IP is a routable/external address (excludes loopback, LAN, link-local, multicast)."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def normalize_domain(domain: str) -> tuple[str, str, bool]:
    """Return (normalized_domain, etld_plus_one, is_ip_literal)."""
    raw = (domain or "").strip().lower().rstrip(".")
    if not raw:
        return "unknown", "unknown", True
    if raw.startswith("ip:"):
        return raw, raw, True
    try:
        ipaddress.ip_address(raw)
        return f"ip:{raw}", f"ip:{raw}", True
    except ValueError:
        pass
    ext = _OFFLINE_TLD(raw)
    if ext.domain and ext.suffix:
        etld1 = f"{ext.domain}.{ext.suffix}"
    else:
        etld1 = raw
    return raw, etld1, False


def _read_dns_name(buf: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    """Decode RFC 1035 domain name with compression pointer loop protection."""
    if depth > 12 or offset >= len(buf):
        return "", len(buf)
    labels: list[str] = []
    pos = offset
    jumped = False
    end_pos = offset

    while pos < len(buf):
        length = buf[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(buf):
                return "", len(buf)
            pointer = ((length & 0x3F) << 8) | buf[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            suffix_name, _ = _read_dns_name(buf, pointer, depth + 1)
            if suffix_name:
                labels.append(suffix_name)
            break
        pos += 1
        if pos + length > len(buf):
            return "", len(buf)
        try:
            labels.append(buf[pos : pos + length].decode("ascii", errors="ignore"))
        except Exception:
            return "", len(buf)
        pos += length
        if not jumped:
            end_pos = pos

    return ".".join(p for p in labels if p).lower(), end_pos


def parse_dns_response(payload: bytes) -> list[tuple[str, str, int]]:
    """Parse a DNS response packet and return [(ip_str, domain, ttl), ...]."""
    if len(payload) < 12:
        return []
    try:
        _txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", payload[:12])
    except struct.error:
        return []
    # QR bit must be 1 (response) and RCODE == 0 (NOERROR)
    if (flags & 0x8000) == 0 or (flags & 0x000F) != 0 or ancount == 0:
        return []

    pos = 12
    qname_primary = ""
    for i in range(min(qdcount, 16)):
        qname, pos = _read_dns_name(payload, pos)
        if i == 0:
            qname_primary = qname
        pos += 4  # QTYPE + QCLASS
        if pos > len(payload):
            return []

    results: list[tuple[str, str, int]] = []
    cname_targets: dict[str, str] = {}

    for _ in range(min(ancount, 64)):
        if pos >= len(payload):
            break
        name, pos = _read_dns_name(payload, pos)
        if pos + 10 > len(payload):
            break
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", payload[pos : pos + 10])
        pos += 10
        if pos + rdlength > len(payload):
            break
        rdata = payload[pos : pos + rdlength]
        pos += rdlength

        if rclass != 1:  # IN
            continue
        effective_ttl = max(60, min(int(ttl), 86400))
        if rtype == 5:  # CNAME
            target, _ = _read_dns_name(payload, pos - rdlength)
            if target and name:
                cname_targets[target] = qname_primary or name
        elif rtype == 1 and rdlength == 4:  # A
            ip_str = socket.inet_ntop(socket.AF_INET, rdata)
            domain = cname_targets.get(name, qname_primary or name)
            if domain:
                results.append((ip_str, domain, effective_ttl))
        elif rtype == 28 and rdlength == 16:  # AAAA
            ip_str = socket.inet_ntop(socket.AF_INET6, rdata)
            domain = cname_targets.get(name, qname_primary or name)
            if domain:
                results.append((ip_str, domain, effective_ttl))
    return results


def extract_tls_sni(payload: bytes) -> str | None:
    """Extract the Server Name Indication (RFC 6066) from a TLS ClientHello TCP payload."""
    # Minimum TLS record (5) + Handshake header (4) + version (2) + random (32) + sid_len (1)
    if len(payload) < 44:
        return None
    # ContentType 0x16 = Handshake; TLS version major == 0x03
    if payload[0] != 0x16 or payload[1] != 0x03:
        return None
    # HandshakeType 0x01 = ClientHello
    if payload[5] != 0x01:
        return None

    pos = 5 + 4  # skip record header + handshake header
    pos += 2 + 32  # client_version + random
    if pos >= len(payload):
        return None

    # Session ID
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > len(payload):
        return None

    # Cipher Suites
    cs_len = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos + 1 > len(payload):
        return None

    # Compression Methods
    comp_len = payload[pos]
    pos += 1 + comp_len
    if pos + 2 > len(payload):
        return None

    # Extensions
    ext_total_len = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2
    ext_end = min(len(payload), pos + ext_total_len)

    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", payload[pos : pos + 4])
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000:  # server_name extension
            sni_pos = pos + 2  # skip server_name_list length
            sni_end = pos + ext_len
            while sni_pos + 3 <= sni_end:
                name_type = payload[sni_pos]
                name_len = struct.unpack("!H", payload[sni_pos + 1 : sni_pos + 3])[0]
                sni_pos += 3
                if sni_pos + name_len > sni_end:
                    break
                if name_type == 0x00:  # host_name
                    try:
                        host = payload[sni_pos : sni_pos + name_len].decode("ascii").strip().lower()
                        if host and "." in host:
                            return host
                    except UnicodeDecodeError:
                        return None
                sni_pos += name_len
        pos += ext_len
    return None


@dataclass
class ParsedHttpRequest:
    method: str
    path: str
    host: str
    content_type: str
    headers: dict[str, str]
    body: bytes


_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ")


def parse_http_request(payload: bytes) -> ParsedHttpRequest | None:
    """Parse a plaintext HTTP/1.x request from a TCP payload (in-memory only)."""
    if not payload or not payload.startswith(_HTTP_METHODS):
        return None
    sep_idx = payload.find(b"\r\n\r\n")
    head_bytes = payload[:sep_idx] if sep_idx != -1 else payload[:4096]
    body = payload[sep_idx + 4 :] if sep_idx != -1 else b""

    lines = head_bytes.split(b"\r\n")
    if not lines:
        return None
    try:
        req_line = lines[0].decode("latin-1")
        parts = req_line.split(" ")
        if len(parts) < 2:
            return None
        method = parts[0].upper()
        raw_target = parts[1]
        # Strip query parameter values immediately — keep path only
        path = raw_target.split("?", 1)[0][:180]
    except Exception:
        return None

    headers: dict[str, str] = {}
    for line in lines[1:64]:
        if b":" not in line:
            continue
        k, v = line.split(b":", 1)
        headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1").strip()

    host = headers.get("host", "").split(":", 1)[0].strip().lower()
    content_type = headers.get("content-type", "")
    return ParsedHttpRequest(
        method=method,
        path=path,
        host=host,
        content_type=content_type,
        headers=headers,
        body=body,
    )


class DomainResolverCache:
    """Thread-safe passive IP -> domain ring buffer."""

    def __init__(self, max_entries: int = 10000) -> None:
        self._lock = threading.Lock()
        self._max_entries = max_entries
        self._ip_to_domain: dict[str, tuple[str, float]] = {}

    def record(self, ip_str: str, domain: str, ttl_seconds: int = 3600) -> None:
        cleaned = (domain or "").strip().lower().rstrip(".")
        if not cleaned or not ip_str:
            return
        expires = time.monotonic() + max(120, min(ttl_seconds, 86400))
        with self._lock:
            if len(self._ip_to_domain) >= self._max_entries:
                # Evict oldest quarter
                now = time.monotonic()
                expired = [k for k, (_, exp) in self._ip_to_domain.items() if exp <= now]
                for k in expired:
                    self._ip_to_domain.pop(k, None)
                if len(self._ip_to_domain) >= self._max_entries:
                    for k in list(self._ip_to_domain.keys())[: self._max_entries // 4]:
                        self._ip_to_domain.pop(k, None)
            self._ip_to_domain[ip_str] = (cleaned, expires)

    def lookup(self, ip_str: str) -> str | None:
        now = time.monotonic()
        with self._lock:
            entry = self._ip_to_domain.get(ip_str)
            if not entry:
                return None
            domain, exp = entry
            if exp < now:
                self._ip_to_domain.pop(ip_str, None)
                return None
            return domain
