"""Passive Windows traffic capture engine.

Default mode (Administrator):
- Dual-handle WinDivert 2.2 in SNIFF | RECV_ONLY mode:
  1. Layer.FLOW handle: captures exact PID <-> 5-tuple on socket creation (zero polling gap).
  2. Layer.NETWORK handle: passively sniffs DNS responses (UDP/TCP 53), TLS ClientHello SNI,
     plaintext HTTP requests (classified in-memory only), and outbound/inbound byte counts.
  Because SNIFF mode never holds or reinjects packets, a Python pause/crash cannot disrupt internet.

Degraded fallback mode (Standard User / non-Admin):
- Polls psutil.net_connections(kind='inet') every 2s + reads local Windows DNS cache.
  Clearly reported in the UI as degraded mode (no packet-level SNI or byte totals).
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any

import psutil

from netmanager.aggregator.rollup_worker import RollupWorker, TrafficObservation
from netmanager.capture.dns_sni import (
    DomainResolverCache,
    extract_tls_sni,
    is_external_ip,
    parse_dns_response,
    parse_http_request,
)
from netmanager.capture.idle_monitor import is_user_idle
from netmanager.capture.process_resolver import ProcessInfo, ProcessResolver
from netmanager.classifier.categories import (
    CAT_ENCRYPTED,
    classify_passive_connection,
    classify_payload,
)
from netmanager.classifier.sensitive_detector import SensitiveDetector

# WinDivert 2.2 WINDIVERT_EVENT constants (windivert.h)
_EVENT_FLOW_ESTABLISHED = 1
_EVENT_FLOW_DELETED = 2


def _is_windows_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _decode_windivert_addr(addr_words: Any, is_ipv6: bool) -> str:
    """Decode WinDivert 2.2 uint32[4] address field into IPv4 or IPv6 string."""
    if not is_ipv6:
        # WinDivert stores IPv4 in addr[0] in host byte order
        raw = struct.pack("!I", int(addr_words[0]) & 0xFFFFFFFF)
        return socket.inet_ntop(socket.AF_INET, raw)
    # WinDivert stores IPv6 as 4 host-order uint32 words, least-significant word first
    raw = struct.pack(
        "!4I",
        int(addr_words[3]) & 0xFFFFFFFF,
        int(addr_words[2]) & 0xFFFFFFFF,
        int(addr_words[1]) & 0xFFFFFFFF,
        int(addr_words[0]) & 0xFFFFFFFF,
    )
    return socket.inet_ntop(socket.AF_INET6, raw)


def _proto_name(proto_num: int, dest_port: int) -> str:
    if proto_num == 6:
        return "TCP"
    if proto_num == 17:
        return "QUIC" if dest_port == 443 else "UDP"
    return str(proto_num)


class PassiveCaptureEngine:
    """Manages WinDivert passive capture with clean automatic fallback to psutil polling."""

    def __init__(
        self,
        rollup_worker: RollupWorker,
        *,
        mode: str = "auto",  # "auto" | "windivert" | "psutil" | "none"
        idle_threshold_getter=None,
    ) -> None:
        self.rollup_worker = rollup_worker
        self.requested_mode = mode
        self._idle_threshold_getter = idle_threshold_getter or (lambda: 300)

        self.process_resolver = ProcessResolver()
        self.domain_cache = DomainResolverCache()
        self.sensitive_detector = SensitiveDetector()

        self._stop_event = threading.Event()
        self._threads: list[threading.Thread] = []
        self._wd_handles: list[Any] = []
        self._handle_lock = threading.Lock()

        # 4-tuple (proto_num, local_port, remote_ip, remote_port) -> (pid, last_seen_mono)
        self._flow_lock = threading.Lock()
        self._flow_pids: dict[tuple[int, int, str, int], tuple[int, float]] = {}
        # (proto_num, local_port) -> (pid, last_seen_mono) — crucial for unconnected UDP/QUIC sockets (e.g. Brave HTTP/3)
        self._port_pids: dict[tuple[int, int], tuple[int, float]] = {}
        # 4-tuple -> SNI / HTTP Host observed on this connection
        self._conn_domains: dict[tuple[int, int, str, int], tuple[str, float]] = {}
        # Track already-counted flows to increment conn_count once per connection
        self._counted_conns: dict[tuple[int, int, str, int], float] = {}
        self._last_ondemand_seed: float = 0.0

        # Status telemetry (local UI only)
        self.active_mode: str = "stopped"
        self.status_note: str = "Not started"
        self.is_admin: bool = _is_windows_admin()
        self.packets_seen: int = 0
        self.flows_seen: int = 0

    def status(self) -> dict[str, Any]:
        return {
            "mode": self.active_mode,
            "is_admin": self.is_admin,
            "status_note": self.status_note,
            "packets_seen": self.packets_seen,
            "flows_seen": self.flows_seen,
        }

    def start(self) -> None:
        if self.requested_mode == "none":
            self.active_mode = "disabled"
            self.status_note = "Capture disabled (dashboard-only / test mode)"
            return

        self._stop_event.clear()
        self._seed_psutil_connections()
        self._seed_windows_dns_cache()

        if self.requested_mode in ("auto", "windivert"):
            if self._try_start_windivert():
                return
            if self.requested_mode == "windivert":
                self.active_mode = "error"
                return

        # Automatic degraded fallback via psutil polling
        self._start_psutil_fallback()

    def stop(self) -> None:
        self._stop_event.set()
        with self._handle_lock:
            for handle in self._wd_handles:
                try:
                    handle.close()
                except Exception:
                    pass
            self._wd_handles.clear()
        for t in self._threads:
            if t.is_alive():
                t.join(timeout=3.0)
        self._threads.clear()
        self.active_mode = "stopped"
        self.status_note = "Stopped cleanly"

    def lookup_pid_for_local_port(self, local_port: int, proto_num: int = 6) -> ProcessInfo:
        """Helper used by Phase 2 mitmdump addon to resolve local client port -> ProcessInfo."""
        # 1. Check live WinDivert/psutil port cache first
        with self._flow_lock:
            entry = self._port_pids.get((proto_num, local_port))
            if entry and entry[0] > 0:
                return self.process_resolver.resolve(entry[0])
            for (pnum, lport, _rip, _rport), (pid, _ts) in self._flow_pids.items():
                if pnum == proto_num and lport == local_port and pid > 0:
                    return self.process_resolver.resolve(pid)
        # 2. Fall back to live psutil socket table
        try:
            kind = "tcp" if proto_num == 6 else "udp"
            for conn in psutil.net_connections(kind=kind):
                if conn.laddr and conn.laddr.port == local_port and conn.pid:
                    return self.process_resolver.resolve(conn.pid)
        except Exception:
            pass
        return self.process_resolver.resolve(-1)

    # --- WinDivert 2.2 Dual-Handle SNIFF Mode ---

    def _try_start_windivert(self) -> bool:
        if sys.platform != "win32":
            self.status_note = "WinDivert requires Windows; using psutil fallback"
            return False
        if not self.is_admin:
            self.status_note = (
                "Degraded mode (not elevated). Restart with Administrator privileges for "
                "WinDivert passive DNS, TLS SNI, and byte totals."
            )
            return False
        try:
            import pydivert
            from pydivert.consts import Flag, Layer

            sniff_flags = Flag.SNIFF | Flag.RECV_ONLY
            flow_handle = pydivert.WinDivert(
                "tcp or udp",
                layer=Layer.FLOW,
                flags=sniff_flags,
            )
            net_handle = pydivert.WinDivert(
                "(outbound and (tcp or udp)) or "
                "(inbound and (tcp or udp))",
                layer=Layer.NETWORK,
                flags=sniff_flags,
            )
            flow_handle.open()
            try:
                net_handle.open()
            except Exception:
                flow_handle.close()
                raise
        except Exception as exc:
            self.status_note = f"WinDivert unavailable ({exc.__class__.__name__}); using psutil fallback"
            return False

        with self._handle_lock:
            self._wd_handles = [flow_handle, net_handle]

        t_flow = threading.Thread(
            target=self._windivert_flow_loop,
            args=(flow_handle,),
            name="netmanager-wd-flow",
            daemon=True,
        )
        t_net = threading.Thread(
            target=self._windivert_network_loop,
            args=(net_handle,),
            name="netmanager-wd-net",
            daemon=True,
        )
        self._threads = [t_flow, t_net]
        t_flow.start()
        t_net.start()
        self.active_mode = "windivert"
        self.status_note = "Passive WinDivert 2.2 (FLOW + NETWORK SNIFF mode active)"
        return True

    def _windivert_flow_loop(self, handle: Any) -> None:
        while not self._stop_event.is_set():
            try:
                pkt = handle.recv()
            except Exception:
                if self._stop_event.is_set():
                    break
                time.sleep(0.05)
                continue
            if pkt is None or pkt.flow is None:
                continue

            flow = pkt.flow
            proto_num = int(flow.Protocol)
            if proto_num not in (6, 17):
                continue
            is_ipv6 = bool(pkt.wd_addr.IPv6) if getattr(pkt, "wd_addr", None) else False
            try:
                remote_ip = _decode_windivert_addr(flow.RemoteAddr, is_ipv6)
            except Exception:
                continue
            if not is_external_ip(remote_ip):
                continue

            local_port = int(flow.LocalPort)
            remote_port = int(flow.RemotePort)
            key = (proto_num, local_port, remote_ip, remote_port)
            pid = int(flow.ProcessId)
            now = time.monotonic()

            if pid > 0 and pkt.event in (_EVENT_FLOW_ESTABLISHED, _EVENT_FLOW_DELETED):
                if pkt.event == _EVENT_FLOW_ESTABLISHED:
                    self.flows_seen += 1
                with self._flow_lock:
                    if len(self._flow_pids) > 16384:
                        self._prune_flow_maps_locked(now)
                    # Record on BOTH ESTABLISHED and DELETED (keep during grace period so
                    # trailing FIN/ACK/RST/QUIC packets never fall back to 'unknown').
                    self._flow_pids[key] = (pid, now)
                    if local_port > 0:
                        self._port_pids[(proto_num, local_port)] = (pid, now)

    def _windivert_network_loop(self, handle: Any) -> None:
        last_psutil_refresh = time.monotonic()
        while not self._stop_event.is_set():
            try:
                pkt = handle.recv()
            except Exception:
                if self._stop_event.is_set():
                    break
                time.sleep(0.05)
                continue
            if pkt is None:
                continue

            self.packets_seen += 1
            if pkt.is_loopback:
                continue

            is_tcp = pkt.tcp is not None
            is_udp = pkt.udp is not None
            if not (is_tcp or is_udp):
                continue

            proto_num = 6 if is_tcp else 17
            src_ip = pkt.src_addr
            dst_ip = pkt.dst_addr
            src_port = int(pkt.src_port or 0)
            dst_port = int(pkt.dst_port or 0)
            payload = bytes(pkt.payload or b"")
            wire_len = len(pkt.raw) if pkt.raw else len(payload)

            # 1. Inbound DNS response -> populate passive IP->domain cache
            if pkt.is_inbound and src_port == 53 and payload:
                dns_payload = payload[2:] if is_tcp and len(payload) > 2 else payload
                for ip_str, domain, ttl in parse_dns_response(dns_payload):
                    self.domain_cache.record(ip_str, domain, ttl)
                continue

            # 2. Skip local/LAN traffic
            remote_ip = dst_ip if pkt.is_outbound else src_ip
            if not remote_ip or not is_external_ip(remote_ip):
                continue

            local_port = src_port if pkt.is_outbound else dst_port
            remote_port = dst_port if pkt.is_outbound else src_port
            # Skip raw DNS queries (UDP and TCP port 53) from cluttering app domain rollups
            if remote_port == 53:
                continue

            key = (proto_num, local_port, remote_ip, remote_port)
            now = time.monotonic()

            # Periodically refresh psutil table for long-lived connections opened pre-start
            if (now - last_psutil_refresh) > 15.0:
                last_psutil_refresh = now
                self._seed_psutil_connections()

            # Resolve PID
            pid = self._resolve_flow_pid(key)
            proc_info = self.process_resolver.resolve(pid)

            # Track connection count once per flow
            conn_inc = 0
            with self._flow_lock:
                if key not in self._counted_conns:
                    self._counted_conns[key] = now
                    conn_inc = 1

            # Inspect outbound payloads in memory (SNI / plaintext HTTP)
            domain: str | None = None
            category = ""
            schema_keys: list[str] = []
            sensitive_tags: list[str] = []
            sensitive_samples: list[dict[str, str]] = []
            endpoint_label = ""

            if pkt.is_outbound and is_tcp and payload:
                # TLS ClientHello SNI
                sni = extract_tls_sni(payload)
                if sni:
                    domain = sni
                    self.domain_cache.record(remote_ip, sni, ttl_seconds=3600)
                    with self._flow_lock:
                        self._conn_domains[key] = (sni, now)
                else:
                    # Plaintext HTTP/1.x classification in memory (never stores raw body)
                    http_req = parse_http_request(payload)
                    if http_req:
                        if http_req.host:
                            domain = http_req.host
                            self.domain_cache.record(remote_ip, http_req.host, ttl_seconds=3600)
                            with self._flow_lock:
                                self._conn_domains[key] = (http_req.host, now)
                        cls = classify_payload(
                            domain=domain or remote_ip,
                            method=http_req.method,
                            path=http_req.path,
                            headers=http_req.headers,
                            body=http_req.body,
                            detector=self.sensitive_detector,
                        )
                        category = cls.category
                        schema_keys = cls.schema_keys
                        endpoint_label = cls.endpoint_label
                        sensitive_tags = [f.tag for f in cls.sensitive_findings]
                        sensitive_samples = [
                            {
                                "tag": f.tag,
                                "preview": f.masked_preview,
                                "location": f.location,
                            }
                            for f in cls.sensitive_findings
                        ]

            if not domain:
                with self._flow_lock:
                    cd = self._conn_domains.get(key)
                    if cd:
                        domain = cd[0]
            if not domain:
                domain = self.domain_cache.lookup(remote_ip) or f"ip:{remote_ip}"

            proto_str = _proto_name(proto_num, remote_port)
            if not category and conn_inc > 0:
                category = classify_passive_connection(
                    domain=domain, dest_port=remote_port, protocol=proto_str, is_plaintext=False
                )

            idle_now = False
            if pkt.is_outbound:
                try:
                    idle_now = is_user_idle(float(self._idle_threshold_getter()))
                except Exception:
                    idle_now = False

            self.rollup_worker.observe(
                TrafficObservation(
                    exe_path=proc_info.exe_path,
                    exe_name=proc_info.exe_name,
                    parent_exe_name=proc_info.parent_exe_name,
                    sample_cmdline=proc_info.sample_cmdline,
                    domain=domain,
                    dest_port=remote_port,
                    protocol=proto_str,
                    inspection_mode="passive",
                    bytes_out=wire_len if pkt.is_outbound else 0,
                    bytes_in=wire_len if pkt.is_inbound else 0,
                    conn_increment=conn_inc,
                    is_idle=idle_now,
                    category=category,
                    schema_keys=schema_keys,
                    sensitive_tags=sensitive_tags,
                    sensitive_samples=sensitive_samples,
                    endpoint_label=endpoint_label,
                )
            )

    def _resolve_flow_pid(self, key: tuple[int, int, str, int]) -> int | None:
        pnum, lport, _rip, _rport = key
        with self._flow_lock:
            entry = self._flow_pids.get(key)
            if entry and entry[0] > 0:
                return entry[0]
            port_entry = self._port_pids.get((pnum, lport))
            if port_entry and port_entry[0] > 0:
                return port_entry[0]

        # On cache miss (e.g., Layer.NETWORK beat Layer.FLOW by <1ms or pre-existing UDP/QUIC socket),
        # do a rate-limited on-demand psutil table refresh so Brave/QUIC sockets resolve immediately.
        now = time.monotonic()
        if (now - self._last_ondemand_seed) >= 0.25:
            self._last_ondemand_seed = now
            self._seed_psutil_connections()
            with self._flow_lock:
                entry = self._flow_pids.get(key)
                if entry and entry[0] > 0:
                    return entry[0]
                port_entry = self._port_pids.get((pnum, lport))
                if port_entry and port_entry[0] > 0:
                    return port_entry[0]
        return None

    def _prune_flow_maps_locked(self, now: float) -> None:
        cutoff = now - 300.0
        for d in (self._flow_pids, self._port_pids, self._conn_domains):
            stale = [k for k, (_, ts) in d.items() if ts < cutoff]
            for k in stale:
                d.pop(k, None)
        stale_c = [k for k, ts in self._counted_conns.items() if ts < cutoff]
        for k in stale_c:
            self._counted_conns.pop(k, None)

    def _seed_psutil_connections(self) -> None:
        now = time.monotonic()
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            return
        with self._flow_lock:
            for c in conns:
                if not c.laddr or not c.pid:
                    continue
                pid = int(c.pid)
                if pid <= 0:
                    continue
                proto_num = 6 if c.type == socket.SOCK_STREAM else 17
                lport = int(c.laddr.port)
                if lport > 0:
                    # Index (proto, local_port) -> pid EVEN when c.raddr is empty!
                    # Windows UDP/QUIC sockets (Brave HTTP/3, Spotify, etc.) have empty raddr.
                    self._port_pids[(proto_num, lport)] = (pid, now)
                if c.raddr and is_external_ip(c.raddr.ip):
                    key = (proto_num, lport, c.raddr.ip, int(c.raddr.port))
                    self._flow_pids[key] = (pid, now)

    # --- Non-Admin Degraded Fallback (psutil polling) ---

    def _start_psutil_fallback(self) -> None:
        self.active_mode = "psutil_fallback"
        if not self.status_note or self.status_note == "Not started":
            self.status_note = (
                "Degraded mode (psutil polling): start as Administrator for WinDivert "
                "passive DNS, TLS SNI, and byte-level totals."
            )
        t = threading.Thread(
            target=self._psutil_poll_loop, name="netmanager-psutil-fallback", daemon=True
        )
        self._threads = [t]
        t.start()

    def _psutil_poll_loop(self) -> None:
        seen_sockets: dict[tuple[int, int, str, int, int], float] = {}
        last_dns_seed = time.monotonic()

        while not self._stop_event.wait(2.0):
            now = time.monotonic()
            if (now - last_dns_seed) > 30.0:
                last_dns_seed = now
                self._seed_windows_dns_cache()

            try:
                conns = psutil.net_connections(kind="inet")
            except Exception:
                continue

            idle_now = False
            try:
                idle_now = is_user_idle(float(self._idle_threshold_getter()))
            except Exception:
                idle_now = False

            active_keys: set[tuple[int, int, str, int, int]] = set()
            for c in conns:
                if not c.laddr or not c.raddr:
                    continue
                remote_ip = c.raddr.ip
                if not is_external_ip(remote_ip):
                    continue
                pid = int(c.pid or -1)
                proto_num = 6 if c.type == socket.SOCK_STREAM else 17
                skey = (pid, int(c.laddr.port), remote_ip, int(c.raddr.port), proto_num)
                active_keys.add(skey)
                if skey in seen_sockets:
                    continue
                seen_sockets[skey] = now
                self.flows_seen += 1

                proc_info = self.process_resolver.resolve(pid)
                domain = self.domain_cache.lookup(remote_ip) or f"ip:{remote_ip}"
                proto_str = _proto_name(proto_num, int(c.raddr.port))
                category = classify_passive_connection(
                    domain=domain,
                    dest_port=int(c.raddr.port),
                    protocol=proto_str,
                    is_plaintext=False,
                )

                self.rollup_worker.observe(
                    TrafficObservation(
                        exe_path=proc_info.exe_path,
                        exe_name=proc_info.exe_name,
                        parent_exe_name=proc_info.parent_exe_name,
                        sample_cmdline=proc_info.sample_cmdline,
                        domain=domain,
                        dest_port=int(c.raddr.port),
                        protocol=proto_str,
                        inspection_mode="passive",
                        bytes_out=0,
                        bytes_in=0,
                        conn_increment=1,
                        is_idle=idle_now,
                        category=category or CAT_ENCRYPTED,
                    )
                )

            # Remove closed sockets from dedup table
            for sk in list(seen_sockets.keys()):
                if sk not in active_keys:
                    seen_sockets.pop(sk, None)

    def _seed_windows_dns_cache(self) -> None:
        """Read local Windows DNS client cache passively (zero network calls)."""
        if sys.platform != "win32":
            return
        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-DnsClientCache | Where-Object { $_.Data -and ($_.Type -eq 1 -or $_.Type -eq 28) } | "
                    "ForEach-Object { \"$($_.Data)|$($_.Entry)|$($_.TimeToLive)\" }",
                ],
                capture_output=True,
                text=True,
                timeout=4,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if proc.returncode != 0:
                return
            for line in proc.stdout.splitlines():
                parts = line.strip().split("|")
                if len(parts) != 3:
                    continue
                ip_str, entry, ttl_s = parts
                try:
                    ipaddress.ip_address(ip_str)
                    ttl = int(ttl_s)
                except ValueError:
                    continue
                if entry and "." in entry:
                    self.domain_cache.record(ip_str, entry, ttl_seconds=max(120, ttl))
        except Exception:
            pass
