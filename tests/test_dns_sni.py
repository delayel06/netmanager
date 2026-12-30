"""Tests for pure-Python passive DNS, TLS ClientHello SNI, and plaintext HTTP parsers."""

from __future__ import annotations

import socket
import struct

from netmanager.capture.dns_sni import (
    DomainResolverCache,
    extract_tls_sni,
    is_external_ip,
    normalize_domain,
    parse_dns_response,
    parse_http_request,
)


def _build_dns_a_response(domain: str, ip_str: str, ttl: int = 300) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    question = labels + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    # Answer uses compression pointer 0xC00C pointing to question name at offset 12
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip_str)
    return header + question + answer


def _build_tls_client_hello(hostname: str) -> bytes:
    host_bytes = hostname.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(host_bytes)) + host_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext

    body = (
        b"\x03\x03"  # TLS 1.2
        + b"\x11" * 32  # random
        + b"\x00"  # session_id len = 0
        + struct.pack("!HH", 2, 0x1301)  # 1 cipher suite
        + b"\x01\x00"  # compression methods
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def test_parse_dns_response_a_record():
    pkt = _build_dns_a_response("telemetry.example.com", "93.184.216.34", ttl=600)
    records = parse_dns_response(pkt)
    assert records == [("93.184.216.34", "telemetry.example.com", 600)]


def test_extract_tls_sni():
    hello = _build_tls_client_hello("api.github.com")
    assert extract_tls_sni(hello) == "api.github.com"
    assert extract_tls_sni(b"not a tls packet") is None


def test_parse_http_request_strips_query_values():
    raw = (
        b"POST /v1/collect?api_key=supersecret123&user=alice HTTP/1.1\r\n"
        b"Host: metrics.vendor.example:80\r\n"
        b"Content-Type: application/json\r\n\r\n"
        b'{"device_id":"abc","os_version":"11"}'
    )
    req = parse_http_request(raw)
    assert req is not None
    assert req.method == "POST"
    assert req.path == "/v1/collect"
    assert "supersecret123" not in req.path
    assert req.host == "metrics.vendor.example"
    assert req.content_type == "application/json"


def test_domain_normalization_and_external_ip():
    dom, etld1, is_ip = normalize_domain("sub.telemetry.vendor.co.uk.")
    assert dom == "sub.telemetry.vendor.co.uk"
    assert etld1 == "vendor.co.uk"
    assert is_ip is False

    dom2, _, is_ip2 = normalize_domain("8.8.8.8")
    assert dom2 == "ip:8.8.8.8"
    assert is_ip2 is True

    assert is_external_ip("93.184.216.34") is True
    assert is_external_ip("127.0.0.1") is False
    assert is_external_ip("192.168.1.10") is False
    assert is_external_ip("10.0.0.5") is False


def test_domain_resolver_cache():
    cache = DomainResolverCache()
    cache.record("93.184.216.34", "Example.COM.", ttl_seconds=300)
    assert cache.lookup("93.184.216.34") == "example.com"
    assert cache.lookup("1.2.3.4") is None
