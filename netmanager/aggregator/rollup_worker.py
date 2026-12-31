"""In-memory batched rollup accumulator that flushes to SQLite on a fixed cadence."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from netmanager.aggregator.anomaly_engine import AnomalyEngine
from netmanager.capture.dns_sni import normalize_domain
from netmanager.db.store import RollupRecord, RollupStore


@dataclass
class TrafficObservation:
    """Single observed outbound connection/request summary (already stripped of raw payloads)."""

    exe_path: str
    exe_name: str
    parent_exe_name: str
    sample_cmdline: str
    domain: str
    dest_port: int
    protocol: str
    inspection_mode: str  # "passive" | "deep"
    bytes_out: int = 0
    bytes_in: int = 0
    conn_increment: int = 0
    is_idle: bool = False
    category: str = ""
    schema_keys: list[str] = field(default_factory=list)
    sensitive_tags: list[str] = field(default_factory=list)
    sensitive_samples: list[dict[str, str]] = field(default_factory=list)
    endpoint_label: str = ""
    timestamp: float | None = None


class RollupWorker:
    """Thread-safe in-memory accumulator -> periodic SQLite upsert + anomaly evaluation."""

    def __init__(
        self,
        store: RollupStore,
        bucket_seconds: int = 900,
        flush_interval_seconds: float = 3.0,
    ) -> None:
        self.store = store
        self.anomaly_engine = AnomalyEngine(store)
        self.bucket_seconds = max(60, int(bucket_seconds))
        self.flush_interval_seconds = max(0.5, float(flush_interval_seconds))
        self._lock = threading.Lock()
        self._pending: dict[tuple, RollupRecord] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_prune_at: float = 0.0
        self._filter_cache_ts: float = 0.0
        self._log_browsers: bool = False
        self._browser_exes: set[str] = set()

    def invalidate_filter_cache(self) -> None:
        self._filter_cache_ts = 0.0

    def _should_drop_browser(self, exe_name: str) -> bool:
        now = time.monotonic()
        if (now - self._filter_cache_ts) > 2.0:
            settings = self.store.get_settings()
            self._log_browsers = bool(settings.get("log_browsers", False))
            self._browser_exes = set(self.store.get_browser_exes())
            self._filter_cache_ts = now
        if self._log_browsers:
            return False
        return (exe_name or "").strip().lower() in self._browser_exes

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop, name="netmanager-rollup-flusher", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        self.flush_now()

    def observe(self, obs: TrafficObservation) -> None:
        exe_name = (obs.exe_name or "unknown").strip()
        if self._should_drop_browser(exe_name):
            return
        ts = int(obs.timestamp if obs.timestamp is not None else time.time())
        bucket_start = (ts // self.bucket_seconds) * self.bucket_seconds
        norm_domain, etld1, is_ip = normalize_domain(obs.domain)
        norm_exe = (obs.exe_path or obs.exe_name or "unknown").strip().lower()

        key = (
            bucket_start,
            norm_exe,
            norm_domain,
            int(obs.dest_port),
            obs.protocol.upper(),
            obs.inspection_mode,
        )

        with self._lock:
            rec = self._pending.get(key)
            if rec is None:
                rec = RollupRecord(
                    bucket_start=bucket_start,
                    exe_path=norm_exe,
                    exe_name=exe_name,
                    parent_exe_name=obs.parent_exe_name or "",
                    sample_cmdline=obs.sample_cmdline or "",
                    domain=norm_domain,
                    etld_plus_one=etld1,
                    is_ip_literal=is_ip,
                    dest_port=int(obs.dest_port),
                    protocol=obs.protocol.upper(),
                    inspection_mode=obs.inspection_mode,
                )
                self._pending[key] = rec

            rec.conn_count += max(0, int(obs.conn_increment))
            rec.bytes_out += max(0, int(obs.bytes_out))
            rec.bytes_in += max(0, int(obs.bytes_in))
            if obs.is_idle:
                rec.idle_conn_count += max(0, int(obs.conn_increment))
                rec.idle_bytes_out += max(0, int(obs.bytes_out))
            if obs.category:
                rec.categories[obs.category] = rec.categories.get(obs.category, 0) + 1
            for k in obs.schema_keys:
                if len(rec.schema_keys) < 150:
                    rec.schema_keys.add(k)
            for tag in obs.sensitive_tags:
                rec.sensitive_tags[tag] = rec.sensitive_tags.get(tag, 0) + 1
            if obs.endpoint_label and len(rec.sample_endpoints) < 30:
                rec.sample_endpoints.add(obs.endpoint_label)
            for sample in obs.sensitive_samples:
                if len(rec.sensitive_samples) < 10:
                    rec.sensitive_samples.append(sample)

    def flush_now(self) -> int:
        with self._lock:
            if not self._pending:
                return 0
            batch = list(self._pending.values())
            self._pending.clear()

        events = self.store.upsert_rollups(batch)
        self.anomaly_engine.evaluate_events(events)

        # Prune expired rollups once per hour
        now = time.monotonic()
        if (now - self._last_prune_at) > 3600.0:
            self._last_prune_at = now
            try:
                self.store.prune_expired()
            except Exception:
                pass
        return len(batch)

    def _run_loop(self) -> None:
        while not self._stop_event.wait(self.flush_interval_seconds):
            try:
                self.flush_now()
            except Exception:
                pass
