"""Thread-safe SQLite (WAL mode) rollup store for NetManager."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from netmanager.config import (
    DEFAULT_IDLE_THRESHOLD_SECONDS,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_URL,
    DEFAULT_RETENTION_DAYS,
    DEFAULT_UPLOAD_SPIKE_MIN_BYTES,
    DEFAULT_UPLOAD_SPIKE_MULTIPLIER,
)

MAX_SCHEMA_KEYS_PER_BUCKET = 150
MAX_ENDPOINTS_PER_BUCKET = 30

DEFAULT_BROWSER_EXES: list[str] = [
    "brave.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "opera.exe",
    "vivaldi.exe",
    "arc.exe",
    "waterfox.exe",
    "chromium.exe",
]

DEFAULT_SETTINGS: dict[str, Any] = {
    "retention_days": DEFAULT_RETENTION_DAYS,
    "idle_threshold_seconds": DEFAULT_IDLE_THRESHOLD_SECONDS,
    "upload_spike_multiplier": DEFAULT_UPLOAD_SPIKE_MULTIPLIER,
    "upload_spike_min_bytes": DEFAULT_UPLOAD_SPIKE_MIN_BYTES,
    "deep_inspection_enabled": False,
    "ollama_enabled": False,
    "ollama_url": DEFAULT_OLLAMA_URL,
    "ollama_model": DEFAULT_OLLAMA_MODEL,
    "log_browsers": False,
    "browser_exes": DEFAULT_BROWSER_EXES,
}


@dataclass
class RollupRecord:
    """In-memory aggregated bucket ready to be merged into SQLite."""

    bucket_start: int
    exe_path: str
    exe_name: str
    parent_exe_name: str
    sample_cmdline: str
    domain: str
    etld_plus_one: str
    is_ip_literal: bool
    dest_port: int
    protocol: str
    inspection_mode: str  # "passive" | "deep"
    conn_count: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    idle_conn_count: int = 0
    idle_bytes_out: int = 0
    categories: dict[str, int] = field(default_factory=dict)
    schema_keys: set[str] = field(default_factory=set)
    sensitive_tags: dict[str, int] = field(default_factory=dict)
    sample_endpoints: set[str] = field(default_factory=set)
    sensitive_samples: list[dict[str, str]] = field(default_factory=list)


def _merge_count_dict(existing_json: str, incoming: dict[str, int]) -> str:
    try:
        data = json.loads(existing_json) if existing_json else {}
    except json.JSONDecodeError:
        data = {}
    for k, v in incoming.items():
        if v:
            data[k] = int(data.get(k, 0)) + int(v)
    return json.dumps(data, sort_keys=True)


def _merge_capped_list(existing_json: str, incoming: set[str], limit: int) -> str:
    try:
        existing = json.loads(existing_json) if existing_json else []
    except json.JSONDecodeError:
        existing = []
    merged = list(dict.fromkeys([*existing, *sorted(incoming)]))
    if len(merged) > limit:
        merged = merged[:limit]
    return json.dumps(merged)


class RollupStore:
    """Encapsulates all SQLite WAL persistence, rollup upserts, alerts, and queries."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = self._connect()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        schema_sql = (Path(__file__).resolve().parent / "schema.sql").read_text(encoding="utf-8")
        with self._lock:
            self._conn.executescript(schema_sql)
            now = int(time.time())
            for key, value in DEFAULT_SETTINGS.items():
                self._conn.execute(
                    "INSERT OR IGNORE INTO settings(key, value_json, updated_at) VALUES (?, ?, ?)",
                    (key, json.dumps(value), now),
                )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass

    # --- Settings ---

    def get_settings(self) -> dict[str, Any]:
        with self._lock:
            rows = self._conn.execute("SELECT key, value_json FROM settings").fetchall()
        result = dict(DEFAULT_SETTINGS)
        for row in rows:
            try:
                result[row["key"]] = json.loads(row["value_json"])
            except json.JSONDecodeError:
                pass
        return result

    def update_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        now = int(time.time())
        with self._lock:
            for key, value in updates.items():
                if key not in DEFAULT_SETTINGS:
                    continue
                self._conn.execute(
                    """
                    INSERT INTO settings(key, value_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
                    """,
                    (key, json.dumps(value), now),
                )
            self._conn.commit()
        return self.get_settings()

    # --- Rollup Ingestion ---

    def upsert_rollups(self, records: list[RollupRecord]) -> list[dict[str, Any]]:
        """Persist a batch of rollups atomically and return metadata needed for anomaly checks."""
        if not records:
            return []
        now = int(time.time())
        events: list[dict[str, Any]] = []

        with self._lock:
            cur = self._conn.cursor()
            for rec in records:
                app_id, is_new_app = self._get_or_create_app(cur, rec, now)
                domain_id, is_new_domain = self._get_or_create_domain(cur, rec, now)
                trust_status, is_new_pair = self._update_baseline(cur, app_id, domain_id, rec, now)

                existing = cur.execute(
                    """
                    SELECT conn_count, bytes_out, bytes_in, idle_conn_count, idle_bytes_out,
                           categories_json, schema_keys_json, sensitive_tags_json, sample_endpoints_json
                    FROM traffic_rollups
                    WHERE bucket_start=? AND app_id=? AND domain_id=?
                      AND dest_port=? AND protocol=? AND inspection_mode=?
                    """,
                    (
                        rec.bucket_start,
                        app_id,
                        domain_id,
                        rec.dest_port,
                        rec.protocol,
                        rec.inspection_mode,
                    ),
                ).fetchone()

                if existing:
                    categories_json = _merge_count_dict(existing["categories_json"], rec.categories)
                    schema_keys_json = _merge_capped_list(
                        existing["schema_keys_json"], rec.schema_keys, MAX_SCHEMA_KEYS_PER_BUCKET
                    )
                    sensitive_tags_json = _merge_count_dict(
                        existing["sensitive_tags_json"], rec.sensitive_tags
                    )
                    sample_endpoints_json = _merge_capped_list(
                        existing["sample_endpoints_json"],
                        rec.sample_endpoints,
                        MAX_ENDPOINTS_PER_BUCKET,
                    )
                    new_bucket_bytes_out = existing["bytes_out"] + rec.bytes_out
                    cur.execute(
                        """
                        UPDATE traffic_rollups
                        SET conn_count = conn_count + ?,
                            bytes_out = bytes_out + ?,
                            bytes_in = bytes_in + ?,
                            idle_conn_count = idle_conn_count + ?,
                            idle_bytes_out = idle_bytes_out + ?,
                            categories_json = ?,
                            schema_keys_json = ?,
                            sensitive_tags_json = ?,
                            sample_endpoints_json = ?
                        WHERE bucket_start=? AND app_id=? AND domain_id=?
                          AND dest_port=? AND protocol=? AND inspection_mode=?
                        """,
                        (
                            rec.conn_count,
                            rec.bytes_out,
                            rec.bytes_in,
                            rec.idle_conn_count,
                            rec.idle_bytes_out,
                            categories_json,
                            schema_keys_json,
                            sensitive_tags_json,
                            sample_endpoints_json,
                            rec.bucket_start,
                            app_id,
                            domain_id,
                            rec.dest_port,
                            rec.protocol,
                            rec.inspection_mode,
                        ),
                    )
                else:
                    categories_json = _merge_count_dict("{}", rec.categories)
                    schema_keys_json = _merge_capped_list(
                        "[]", rec.schema_keys, MAX_SCHEMA_KEYS_PER_BUCKET
                    )
                    sensitive_tags_json = _merge_count_dict("{}", rec.sensitive_tags)
                    sample_endpoints_json = _merge_capped_list(
                        "[]", rec.sample_endpoints, MAX_ENDPOINTS_PER_BUCKET
                    )
                    new_bucket_bytes_out = rec.bytes_out
                    cur.execute(
                        """
                        INSERT INTO traffic_rollups(
                            bucket_start, app_id, domain_id, dest_port, protocol, inspection_mode,
                            conn_count, bytes_out, bytes_in, idle_conn_count, idle_bytes_out,
                            categories_json, schema_keys_json, sensitive_tags_json, sample_endpoints_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec.bucket_start,
                            app_id,
                            domain_id,
                            rec.dest_port,
                            rec.protocol,
                            rec.inspection_mode,
                            rec.conn_count,
                            rec.bytes_out,
                            rec.bytes_in,
                            rec.idle_conn_count,
                            rec.idle_bytes_out,
                            categories_json,
                            schema_keys_json,
                            sensitive_tags_json,
                            sample_endpoints_json,
                        ),
                    )

                events.append(
                    {
                        "app_id": app_id,
                        "exe_name": rec.exe_name,
                        "exe_path": rec.exe_path,
                        "domain_id": domain_id,
                        "domain": rec.domain,
                        "bucket_start": rec.bucket_start,
                        "dest_port": rec.dest_port,
                        "protocol": rec.protocol,
                        "inspection_mode": rec.inspection_mode,
                        "is_new_app": is_new_app,
                        "is_new_domain": is_new_domain,
                        "is_new_pair": is_new_pair,
                        "trust_status": trust_status,
                        "bytes_out_delta": rec.bytes_out,
                        "bucket_bytes_out": new_bucket_bytes_out,
                        "idle_bytes_out": rec.idle_bytes_out,
                        "idle_conn_count": rec.idle_conn_count,
                        "sensitive_tags": dict(rec.sensitive_tags),
                        "sensitive_samples": list(rec.sensitive_samples),
                    }
                )
            self._conn.commit()
        return events

    def _get_or_create_app(
        self, cur: sqlite3.Cursor, rec: RollupRecord, now: int
    ) -> tuple[int, bool]:
        row = cur.execute("SELECT id FROM apps WHERE exe_path=?", (rec.exe_path,)).fetchone()
        if row:
            cur.execute(
                """
                UPDATE apps
                SET last_seen_at = MAX(last_seen_at, ?),
                    parent_exe_name = CASE WHEN parent_exe_name='' THEN ? ELSE parent_exe_name END,
                    sample_cmdline = CASE WHEN sample_cmdline='' THEN ? ELSE sample_cmdline END
                WHERE id=?
                """,
                (now, rec.parent_exe_name, rec.sample_cmdline, row["id"]),
            )
            return int(row["id"]), False
        cur.execute(
            """
            INSERT INTO apps(exe_path, exe_name, parent_exe_name, sample_cmdline, first_seen_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (rec.exe_path, rec.exe_name, rec.parent_exe_name, rec.sample_cmdline, now, now),
        )
        return int(cur.lastrowid), True

    def _get_or_create_domain(
        self, cur: sqlite3.Cursor, rec: RollupRecord, now: int
    ) -> tuple[int, bool]:
        row = cur.execute("SELECT id FROM domains WHERE domain=?", (rec.domain,)).fetchone()
        if row:
            cur.execute(
                "UPDATE domains SET last_seen_at = MAX(last_seen_at, ?) WHERE id=?",
                (now, row["id"]),
            )
            return int(row["id"]), False
        cur.execute(
            """
            INSERT INTO domains(domain, etld_plus_one, is_ip_literal, first_seen_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (rec.domain, rec.etld_plus_one, 1 if rec.is_ip_literal else 0, now, now),
        )
        return int(cur.lastrowid), True

    def _update_baseline(
        self, cur: sqlite3.Cursor, app_id: int, domain_id: int, rec: RollupRecord, now: int
    ) -> tuple[str, bool]:
        row = cur.execute(
            "SELECT trust_status FROM app_domain_baselines WHERE app_id=? AND domain_id=?",
            (app_id, domain_id),
        ).fetchone()
        if row:
            cur.execute(
                """
                UPDATE app_domain_baselines
                SET last_seen_at = MAX(last_seen_at, ?),
                    total_bytes_out = total_bytes_out + ?,
                    total_conns = total_conns + ?,
                    updated_at = ?
                WHERE app_id=? AND domain_id=?
                """,
                (now, rec.bytes_out, rec.conn_count, now, app_id, domain_id),
            )
            return str(row["trust_status"]), False
        cur.execute(
            """
            INSERT INTO app_domain_baselines(
                app_id, domain_id, first_seen_at, last_seen_at,
                total_bytes_out, total_conns, trust_status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'unreviewed', ?)
            """,
            (app_id, domain_id, now, now, rec.bytes_out, rec.conn_count, now),
        )
        return "unreviewed", True

    # --- Alerts ---

    def record_alert(
        self,
        *,
        severity: str,
        alert_type: str,
        app_id: int | None,
        domain_id: int | None,
        bucket_start: int,
        title: str,
        summary: str,
        details: dict[str, Any],
        dedup_key: str,
        created_at: int | None = None,
    ) -> bool:
        now = created_at if created_at is not None else int(time.time())
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO alerts(
                    created_at, severity, alert_type, app_id, domain_id,
                    bucket_start, title, summary, details_json, dedup_key
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    severity,
                    alert_type,
                    app_id,
                    domain_id,
                    bucket_start,
                    title,
                    summary,
                    json.dumps(details, sort_keys=True),
                    dedup_key,
                ),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_app_rolling_avg_bucket_bytes(
        self, app_id: int, current_bucket: int, lookback_seconds: int = 7 * 86400
    ) -> tuple[float, int]:
        """Return (average_bytes_out_per_bucket, prior_bucket_count) for an app over lookback window."""
        since = current_bucket - lookback_seconds
        with self._lock:
            row = self._conn.execute(
                """
                SELECT AVG(bucket_bytes) AS avg_bytes, COUNT(*) AS cnt
                FROM (
                    SELECT bucket_start, SUM(bytes_out) AS bucket_bytes
                    FROM traffic_rollups
                    WHERE app_id=? AND bucket_start >= ? AND bucket_start < ?
                    GROUP BY bucket_start
                )
                """,
                (app_id, since, current_bucket),
            ).fetchone()
        if not row or not row["cnt"]:
            return 0.0, 0
        return float(row["avg_bytes"] or 0.0), int(row["cnt"])

    def get_browser_exes(self) -> list[str]:
        raw = self.get_settings().get("browser_exes", DEFAULT_BROWSER_EXES)
        if not isinstance(raw, list):
            return list(DEFAULT_BROWSER_EXES)
        return sorted({str(x).strip().lower() for x in raw if str(x).strip()})

    def _app_scope_clause(self, scope: str, alias: str = "a") -> tuple[str, list[Any]]:
        """Return (SQL condition, params) to separate installed apps from browsers."""
        browsers = self.get_browser_exes()
        if scope == "all" or not browsers:
            if scope == "browsers":
                return "1 = 0", []
            return "1 = 1", []
        placeholders = ",".join("?" for _ in browsers)
        if scope == "browsers":
            return f"LOWER({alias}.exe_name) IN ({placeholders})", list(browsers)
        # Default "apps": exclude browser executables
        return f"LOWER({alias}.exe_name) NOT IN ({placeholders})", list(browsers)

    # --- Dashboard Queries ---

    def get_overview(self, since: int, until: int, scope: str = "apps") -> dict[str, Any]:
        scope_sql, scope_params = self._app_scope_clause(scope, "a")
        with self._lock:
            totals = self._conn.execute(
                f"""
                SELECT
                    COALESCE(SUM(r.bytes_out), 0) AS total_bytes_out,
                    COALESCE(SUM(r.bytes_in), 0) AS total_bytes_in,
                    COALESCE(SUM(r.conn_count), 0) AS total_conns,
                    COALESCE(SUM(r.idle_bytes_out), 0) AS total_idle_bytes_out,
                    COUNT(DISTINCT r.app_id) AS active_apps,
                    COUNT(DISTINCT r.domain_id) AS unique_domains
                FROM traffic_rollups r
                JOIN apps a ON a.id = r.app_id
                WHERE r.bucket_start >= ? AND r.bucket_start <= ? AND {scope_sql}
                """,
                (since, until, *scope_params),
            ).fetchone()

            top_by_volume = self._conn.execute(
                f"""
                SELECT
                    a.id, a.exe_name, a.exe_path,
                    SUM(r.bytes_out) AS bytes_out,
                    SUM(r.bytes_in) AS bytes_in,
                    SUM(r.conn_count) AS conn_count,
                    COUNT(DISTINCT r.domain_id) AS unique_domains,
                    SUM(CASE WHEN r.inspection_mode='deep' THEN 1 ELSE 0 END) AS deep_buckets
                FROM traffic_rollups r
                JOIN apps a ON a.id = r.app_id
                WHERE r.bucket_start >= ? AND r.bucket_start <= ? AND {scope_sql}
                GROUP BY a.id
                ORDER BY bytes_out DESC
                LIMIT 10
                """,
                (since, until, *scope_params),
            ).fetchall()

            top_by_domains = self._conn.execute(
                f"""
                SELECT
                    a.id, a.exe_name, a.exe_path,
                    COUNT(DISTINCT r.domain_id) AS unique_domains,
                    SUM(r.bytes_out) AS bytes_out,
                    SUM(r.conn_count) AS conn_count
                FROM traffic_rollups r
                JOIN apps a ON a.id = r.app_id
                WHERE r.bucket_start >= ? AND r.bucket_start <= ? AND {scope_sql}
                GROUP BY a.id
                ORDER BY unique_domains DESC, bytes_out DESC
                LIMIT 10
                """,
                (since, until, *scope_params),
            ).fetchall()

            timeline = self._conn.execute(
                f"""
                SELECT
                    r.bucket_start,
                    SUM(r.bytes_out) AS bytes_out,
                    SUM(r.bytes_in) AS bytes_in,
                    SUM(r.idle_bytes_out) AS idle_bytes_out,
                    SUM(r.conn_count) AS conn_count
                FROM traffic_rollups r
                JOIN apps a ON a.id = r.app_id
                WHERE r.bucket_start >= ? AND r.bucket_start <= ? AND {scope_sql}
                GROUP BY r.bucket_start
                ORDER BY r.bucket_start ASC
                """,
                (since, until, *scope_params),
            ).fetchall()

            raw_cats_and_tags = self._conn.execute(
                f"""
                SELECT r.categories_json, r.sensitive_tags_json, r.inspection_mode
                FROM traffic_rollups r
                JOIN apps a ON a.id = r.app_id
                WHERE r.bucket_start >= ? AND r.bucket_start <= ? AND {scope_sql}
                """,
                (since, until, *scope_params),
            ).fetchall()

            unack_alerts = self._conn.execute(
                f"""
                SELECT COUNT(*) AS cnt
                FROM alerts al
                LEFT JOIN apps a ON a.id = al.app_id
                WHERE al.acknowledged=0 AND (al.app_id IS NULL OR {scope_sql})
                """,
                scope_params,
            ).fetchone()["cnt"]

        categories: dict[str, int] = {}
        sensitive_tags: dict[str, int] = {}
        deep_count = 0
        passive_count = 0
        for row in raw_cats_and_tags:
            if row["inspection_mode"] == "deep":
                deep_count += 1
            else:
                passive_count += 1
            for k, v in json.loads(row["categories_json"] or "{}").items():
                categories[k] = categories.get(k, 0) + int(v)
            for k, v in json.loads(row["sensitive_tags_json"] or "{}").items():
                sensitive_tags[k] = sensitive_tags.get(k, 0) + int(v)

        return {
            "window": {"since": since, "until": until},
            "scope": scope,
            "totals": {
                "bytes_out": int(totals["total_bytes_out"]),
                "bytes_in": int(totals["total_bytes_in"]),
                "conn_count": int(totals["total_conns"]),
                "idle_bytes_out": int(totals["total_idle_bytes_out"]),
                "active_apps": int(totals["active_apps"]),
                "unique_domains": int(totals["unique_domains"]),
                "unacknowledged_alerts": int(unack_alerts),
                "deep_buckets": deep_count,
                "passive_buckets": passive_count,
            },
            "top_apps_by_volume": [dict(r) for r in top_by_volume],
            "top_apps_by_domains": [dict(r) for r in top_by_domains],
            "categories": dict(sorted(categories.items(), key=lambda kv: kv[1], reverse=True)),
            "sensitive_tags": dict(
                sorted(sensitive_tags.items(), key=lambda kv: kv[1], reverse=True)
            ),
            "timeline": [dict(r) for r in timeline],
        }

    def list_apps(
        self, since: int, until: int, search: str = "", scope: str = "apps"
    ) -> list[dict[str, Any]]:
        like = f"%{search.strip().lower()}%"
        scope_sql, scope_params = self._app_scope_clause(scope, "a")
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT
                    a.id, a.exe_name, a.exe_path, a.parent_exe_name,
                    a.first_seen_at, a.last_seen_at, a.is_trusted_app,
                    COALESCE(SUM(r.bytes_out), 0) AS bytes_out,
                    COALESCE(SUM(r.bytes_in), 0) AS bytes_in,
                    COALESCE(SUM(r.conn_count), 0) AS conn_count,
                    COALESCE(SUM(r.idle_bytes_out), 0) AS idle_bytes_out,
                    COUNT(DISTINCT r.domain_id) AS unique_domains
                FROM apps a
                LEFT JOIN traffic_rollups r
                    ON r.app_id = a.id AND r.bucket_start >= ? AND r.bucket_start <= ?
                WHERE (LOWER(a.exe_name) LIKE ? OR LOWER(a.exe_path) LIKE ?) AND {scope_sql}
                GROUP BY a.id
                HAVING conn_count > 0 OR a.last_seen_at >= ?
                ORDER BY bytes_out DESC, conn_count DESC
                """,
                (since, until, like, like, *scope_params, since),
            ).fetchall()

            app_ids = [int(r["id"]) for r in rows]
            meta_by_app = self._aggregate_tags_by_group("app_id", app_ids, since, until)

        result = []
        for r in rows:
            d = dict(r)
            meta = meta_by_app.get(d["id"], {})
            d["categories"] = meta.get("categories", {})
            d["sensitive_tags"] = meta.get("sensitive_tags", {})
            d["inspection_modes"] = meta.get("inspection_modes", [])
            result.append(d)
        return result

    def get_app_detail(self, app_id: int, since: int, until: int) -> dict[str, Any] | None:
        with self._lock:
            app = self._conn.execute("SELECT * FROM apps WHERE id=?", (app_id,)).fetchone()
            if not app:
                return None
            rollup_rows = self._conn.execute(
                """
                SELECT
                    d.id AS domain_id, d.domain, d.etld_plus_one, d.is_ip_literal,
                    COALESCE(b.trust_status, 'unreviewed') AS trust_status,
                    COALESCE(b.notes, '') AS notes,
                    r.dest_port, r.protocol, r.inspection_mode,
                    r.conn_count, r.bytes_out, r.bytes_in,
                    r.idle_conn_count, r.idle_bytes_out,
                    r.categories_json, r.schema_keys_json,
                    r.sensitive_tags_json, r.sample_endpoints_json
                FROM traffic_rollups r
                JOIN domains d ON d.id = r.domain_id
                LEFT JOIN app_domain_baselines b
                    ON b.app_id = r.app_id AND b.domain_id = r.domain_id
                WHERE r.app_id=? AND r.bucket_start >= ? AND r.bucket_start <= ?
                """,
                (app_id, since, until),
            ).fetchall()

            alerts = self._conn.execute(
                """
                SELECT al.*, d.domain
                FROM alerts al
                LEFT JOIN domains d ON d.id = al.domain_id
                WHERE al.app_id=?
                ORDER BY al.created_at DESC
                LIMIT 30
                """,
                (app_id,),
            ).fetchall()

        by_domain: dict[int, dict[str, Any]] = {}
        total_out = 0
        total_in = 0
        total_conns = 0
        all_categories: dict[str, int] = {}
        all_sensitive: dict[str, int] = {}

        for row in rollup_rows:
            did = int(row["domain_id"])
            entry = by_domain.setdefault(
                did,
                {
                    "domain_id": did,
                    "domain": row["domain"],
                    "etld_plus_one": row["etld_plus_one"],
                    "is_ip_literal": bool(row["is_ip_literal"]),
                    "trust_status": row["trust_status"],
                    "notes": row["notes"],
                    "bytes_out": 0,
                    "bytes_in": 0,
                    "conn_count": 0,
                    "idle_bytes_out": 0,
                    "ports": set(),
                    "protocols": set(),
                    "inspection_modes": set(),
                    "categories": {},
                    "schema_keys": set(),
                    "sensitive_tags": {},
                    "sample_endpoints": set(),
                },
            )
            entry["bytes_out"] += int(row["bytes_out"])
            entry["bytes_in"] += int(row["bytes_in"])
            entry["conn_count"] += int(row["conn_count"])
            entry["idle_bytes_out"] += int(row["idle_bytes_out"])
            entry["ports"].add(int(row["dest_port"]))
            entry["protocols"].add(row["protocol"])
            entry["inspection_modes"].add(row["inspection_mode"])

            total_out += int(row["bytes_out"])
            total_in += int(row["bytes_in"])
            total_conns += int(row["conn_count"])

            for k, v in json.loads(row["categories_json"] or "{}").items():
                entry["categories"][k] = entry["categories"].get(k, 0) + int(v)
                all_categories[k] = all_categories.get(k, 0) + int(v)
            for k, v in json.loads(row["sensitive_tags_json"] or "{}").items():
                entry["sensitive_tags"][k] = entry["sensitive_tags"].get(k, 0) + int(v)
                all_sensitive[k] = all_sensitive.get(k, 0) + int(v)
            for key in json.loads(row["schema_keys_json"] or "[]"):
                entry["schema_keys"].add(key)
            for ep in json.loads(row["sample_endpoints_json"] or "[]"):
                entry["sample_endpoints"].add(ep)

        domains_list = []
        for entry in by_domain.values():
            entry["ports"] = sorted(entry["ports"])
            entry["protocols"] = sorted(entry["protocols"])
            entry["inspection_modes"] = sorted(entry["inspection_modes"])
            entry["schema_keys"] = sorted(entry["schema_keys"])[:150]
            entry["sample_endpoints"] = sorted(entry["sample_endpoints"])[:30]
            domains_list.append(entry)
        domains_list.sort(key=lambda x: (x["bytes_out"], x["conn_count"]), reverse=True)

        return {
            "app": dict(app),
            "summary": {
                "bytes_out": total_out,
                "bytes_in": total_in,
                "conn_count": total_conns,
                "unique_domains": len(domains_list),
                "categories": all_categories,
                "sensitive_tags": all_sensitive,
            },
            "domains": domains_list,
            "alerts": [
                {**dict(a), "details": json.loads(a["details_json"] or "{}")} for a in alerts
            ],
        }

    def list_domains(
        self, since: int, until: int, search: str = "", scope: str = "apps"
    ) -> list[dict[str, Any]]:
        like = f"%{search.strip().lower()}%"
        scope_sql, scope_params = self._app_scope_clause(scope, "a")
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT
                    d.id, d.domain, d.etld_plus_one, d.is_ip_literal,
                    d.first_seen_at, d.last_seen_at,
                    COALESCE(SUM(r.bytes_out), 0) AS bytes_out,
                    COALESCE(SUM(r.bytes_in), 0) AS bytes_in,
                    COALESCE(SUM(r.conn_count), 0) AS conn_count,
                    COUNT(DISTINCT r.app_id) AS app_count
                FROM domains d
                JOIN traffic_rollups r
                    ON r.domain_id = d.id AND r.bucket_start >= ? AND r.bucket_start <= ?
                JOIN apps a ON a.id = r.app_id
                WHERE LOWER(d.domain) LIKE ? AND {scope_sql}
                GROUP BY d.id
                HAVING conn_count > 0
                ORDER BY bytes_out DESC, conn_count DESC
                """,
                (since, until, like, *scope_params),
            ).fetchall()

            domain_ids = [int(r["id"]) for r in rows]
            meta_by_domain = self._aggregate_tags_by_group(
                "domain_id", domain_ids, since, until, scope=scope
            )

        result = []
        for r in rows:
            d = dict(r)
            meta = meta_by_domain.get(d["id"], {})
            d["categories"] = meta.get("categories", {})
            d["sensitive_tags"] = meta.get("sensitive_tags", {})
            d["inspection_modes"] = meta.get("inspection_modes", [])
            result.append(d)
        return result

    def get_domain_detail(self, domain_id: int, since: int, until: int) -> dict[str, Any] | None:
        with self._lock:
            dom = self._conn.execute("SELECT * FROM domains WHERE id=?", (domain_id,)).fetchone()
            if not dom:
                return None
            rollup_rows = self._conn.execute(
                """
                SELECT
                    a.id AS app_id, a.exe_name, a.exe_path,
                    COALESCE(b.trust_status, 'unreviewed') AS trust_status,
                    COALESCE(b.notes, '') AS notes,
                    r.dest_port, r.protocol, r.inspection_mode,
                    r.conn_count, r.bytes_out, r.bytes_in, r.idle_bytes_out,
                    r.categories_json, r.schema_keys_json,
                    r.sensitive_tags_json, r.sample_endpoints_json
                FROM traffic_rollups r
                JOIN apps a ON a.id = r.app_id
                LEFT JOIN app_domain_baselines b
                    ON b.app_id = r.app_id AND b.domain_id = r.domain_id
                WHERE r.domain_id=? AND r.bucket_start >= ? AND r.bucket_start <= ?
                """,
                (domain_id, since, until),
            ).fetchall()

        by_app: dict[int, dict[str, Any]] = {}
        total_out = 0
        total_in = 0
        total_conns = 0
        modes_all: set[str] = set()

        for row in rollup_rows:
            aid = int(row["app_id"])
            entry = by_app.setdefault(
                aid,
                {
                    "app_id": aid,
                    "exe_name": row["exe_name"],
                    "exe_path": row["exe_path"],
                    "trust_status": row["trust_status"],
                    "notes": row["notes"],
                    "bytes_out": 0,
                    "bytes_in": 0,
                    "conn_count": 0,
                    "idle_bytes_out": 0,
                    "ports": set(),
                    "inspection_modes": set(),
                    "categories": {},
                    "schema_keys": set(),
                    "sensitive_tags": {},
                    "sample_endpoints": set(),
                },
            )
            entry["bytes_out"] += int(row["bytes_out"])
            entry["bytes_in"] += int(row["bytes_in"])
            entry["conn_count"] += int(row["conn_count"])
            entry["idle_bytes_out"] += int(row["idle_bytes_out"])
            entry["ports"].add(int(row["dest_port"]))
            entry["inspection_modes"].add(row["inspection_mode"])
            modes_all.add(row["inspection_mode"])

            total_out += int(row["bytes_out"])
            total_in += int(row["bytes_in"])
            total_conns += int(row["conn_count"])

            for k, v in json.loads(row["categories_json"] or "{}").items():
                entry["categories"][k] = entry["categories"].get(k, 0) + int(v)
            for k, v in json.loads(row["sensitive_tags_json"] or "{}").items():
                entry["sensitive_tags"][k] = entry["sensitive_tags"].get(k, 0) + int(v)
            for key in json.loads(row["schema_keys_json"] or "[]"):
                entry["schema_keys"].add(key)
            for ep in json.loads(row["sample_endpoints_json"] or "[]"):
                entry["sample_endpoints"].add(ep)

        apps_list = []
        for entry in by_app.values():
            entry["ports"] = sorted(entry["ports"])
            entry["inspection_modes"] = sorted(entry["inspection_modes"])
            entry["schema_keys"] = sorted(entry["schema_keys"])[:150]
            entry["sample_endpoints"] = sorted(entry["sample_endpoints"])[:30]
            apps_list.append(entry)
        apps_list.sort(key=lambda x: (x["bytes_out"], x["conn_count"]), reverse=True)

        return {
            "domain": dict(dom),
            "summary": {
                "bytes_out": total_out,
                "bytes_in": total_in,
                "conn_count": total_conns,
                "app_count": len(apps_list),
                "inspection_modes": sorted(modes_all),
            },
            "apps": apps_list,
        }

    def list_alerts(
        self, include_acknowledged: bool = False, limit: int = 100, scope: str = "apps"
    ) -> list[dict[str, Any]]:
        scope_sql, scope_params = self._app_scope_clause(scope, "a")
        conds = [f"(al.app_id IS NULL OR {scope_sql})"]
        if not include_acknowledged:
            conds.append("al.acknowledged = 0")
        where_sql = "WHERE " + " AND ".join(conds)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT
                    al.*,
                    a.exe_name, a.exe_path,
                    d.domain,
                    COALESCE(b.trust_status, 'unreviewed') AS trust_status
                FROM alerts al
                LEFT JOIN apps a ON a.id = al.app_id
                LEFT JOIN domains d ON d.id = al.domain_id
                LEFT JOIN app_domain_baselines b
                    ON b.app_id = al.app_id AND b.domain_id = al.domain_id
                {where_sql}
                ORDER BY al.created_at DESC
                LIMIT ?
                """,
                (*scope_params, limit),
            ).fetchall()
        return [{**dict(r), "details": json.loads(r["details_json"] or "{}")} for r in rows]

    def acknowledge_alert(self, alert_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def acknowledge_all_alerts(self) -> int:
        with self._lock:
            cur = self._conn.execute("UPDATE alerts SET acknowledged=1 WHERE acknowledged=0")
            self._conn.commit()
            return cur.rowcount

    def set_pair_trust(
        self, app_id: int, domain_id: int, trust_status: str, notes: str = ""
    ) -> bool:
        if trust_status not in ("unreviewed", "expected", "flagged"):
            raise ValueError(f"Invalid trust_status: {trust_status!r}")
        now = int(time.time())
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO app_domain_baselines(
                    app_id, domain_id, first_seen_at, last_seen_at,
                    total_bytes_out, total_conns, trust_status, notes, updated_at
                ) VALUES (?, ?, ?, ?, 0, 0, ?, ?, ?)
                ON CONFLICT(app_id, domain_id)
                DO UPDATE SET trust_status=excluded.trust_status,
                              notes=excluded.notes,
                              updated_at=excluded.updated_at
                """,
                (app_id, domain_id, now, now, trust_status, notes, now),
            )
            if trust_status == "expected":
                # Auto-acknowledge informational/new-pair alerts for trusted pairs so noise fades out
                self._conn.execute(
                    """
                    UPDATE alerts SET acknowledged=1
                    WHERE app_id=? AND domain_id=?
                      AND alert_type IN ('new_app', 'new_app_domain', 'idle_traffic')
                    """,
                    (app_id, domain_id),
                )
            self._conn.commit()
            return cur.rowcount > 0

    def list_trusted_pairs(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    b.app_id, b.domain_id, b.trust_status, b.notes,
                    b.total_bytes_out, b.total_conns, b.updated_at,
                    a.exe_name, a.exe_path, d.domain
                FROM app_domain_baselines b
                JOIN apps a ON a.id = b.app_id
                JOIN domains d ON d.id = b.domain_id
                WHERE b.trust_status != 'unreviewed'
                ORDER BY b.updated_at DESC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Retention & Purge ---

    def prune_expired(self, retention_days: int | None = None) -> dict[str, int]:
        if retention_days is None:
            retention_days = int(self.get_settings().get("retention_days", DEFAULT_RETENTION_DAYS))
        cutoff = int(time.time()) - max(1, retention_days) * 86400
        with self._lock:
            r_del = self._conn.execute(
                "DELETE FROM traffic_rollups WHERE bucket_start < ?", (cutoff,)
            ).rowcount
            a_del = self._conn.execute(
                "DELETE FROM alerts WHERE created_at < ? AND acknowledged = 1", (cutoff,)
            ).rowcount
            self._conn.commit()
        return {"rollups_deleted": r_del, "alerts_deleted": a_del}

    def purge_browser_data(self) -> dict[str, int]:
        """Delete all recorded data for browser executables without touching installed apps."""
        browsers = self.get_browser_exes()
        if not browsers:
            return {"apps_deleted": 0, "domains_cleaned": 0}
        placeholders = ",".join("?" for _ in browsers)
        with self._lock:
            apps_del = self._conn.execute(
                f"DELETE FROM apps WHERE LOWER(exe_name) IN ({placeholders})",
                browsers,
            ).rowcount
            doms_del = self._conn.execute(
                """
                DELETE FROM domains
                WHERE id NOT IN (SELECT DISTINCT domain_id FROM traffic_rollups)
                  AND id NOT IN (SELECT DISTINCT domain_id FROM app_domain_baselines)
                """
            ).rowcount
            self._conn.commit()
        return {"apps_deleted": int(apps_del), "domains_cleaned": int(doms_del)}

    def purge_all_data(self) -> None:
        """One-click wipe of all observed traffic, apps, domains, baselines, and alerts."""
        with self._lock:
            self._conn.execute("DELETE FROM alerts")
            self._conn.execute("DELETE FROM traffic_rollups")
            self._conn.execute("DELETE FROM app_domain_baselines")
            self._conn.execute("DELETE FROM domains")
            self._conn.execute("DELETE FROM apps")
            self._conn.execute("DELETE FROM settings WHERE key = 'active_checkpoint'")
            self._conn.commit()
            self._conn.execute("VACUUM")

    # --- Point-in-Time Checkpoint ("Watch From Now") ---

    def create_checkpoint(self) -> dict[str, Any]:
        """Snapshot exact current cumulative counters so future queries show ONLY activity after now."""
        now = int(time.time())
        with self._lock:
            pair_rows = self._conn.execute(
                """
                SELECT app_id, domain_id,
                       COALESCE(SUM(bytes_out), 0) AS bytes_out,
                       COALESCE(SUM(bytes_in), 0) AS bytes_in,
                       COALESCE(SUM(conn_count), 0) AS conn_count,
                       COALESCE(SUM(idle_bytes_out), 0) AS idle_bytes_out
                FROM traffic_rollups
                GROUP BY app_id, domain_id
                """
            ).fetchall()
            bucket_rows = self._conn.execute(
                """
                SELECT bucket_start, app_id,
                       COALESCE(SUM(bytes_out), 0) AS bytes_out,
                       COALESCE(SUM(bytes_in), 0) AS bytes_in,
                       COALESCE(SUM(idle_bytes_out), 0) AS idle_bytes_out,
                       COALESCE(SUM(conn_count), 0) AS conn_count
                FROM traffic_rollups
                WHERE bucket_start >= ?
                GROUP BY bucket_start, app_id
                """,
                ((now // 900) * 900,),
            ).fetchall()

            snapshot = {
                "marked_at": now,
                "pairs": {
                    f"{int(r['app_id'])}:{int(r['domain_id'])}": {
                        "bytes_out": int(r["bytes_out"]),
                        "bytes_in": int(r["bytes_in"]),
                        "conn_count": int(r["conn_count"]),
                        "idle_bytes_out": int(r["idle_bytes_out"]),
                    }
                    for r in pair_rows
                },
                "buckets": {
                    f"{int(r['bucket_start'])}:{int(r['app_id'])}": {
                        "bytes_out": int(r["bytes_out"]),
                        "bytes_in": int(r["bytes_in"]),
                        "idle_bytes_out": int(r["idle_bytes_out"]),
                        "conn_count": int(r["conn_count"]),
                    }
                    for r in bucket_rows
                },
            }
            self._conn.execute(
                """
                INSERT INTO settings(key, value_json, updated_at)
                VALUES ('active_checkpoint', ?, ?)
                ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at
                """,
                (json.dumps(snapshot), now),
            )
            self._conn.commit()
        return {"marked_at": now}

    def get_checkpoint(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT value_json FROM settings WHERE key='active_checkpoint'"
            ).fetchone()
        if not row:
            return None
        try:
            data = json.loads(row["value_json"])
            if isinstance(data, dict) and "marked_at" in data:
                return data
        except json.JSONDecodeError:
            pass
        return None

    def clear_checkpoint(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM settings WHERE key='active_checkpoint'")
            self._conn.commit()

    def _compute_checkpoint_deltas(
        self, snapshot: dict[str, Any], scope: str = "apps"
    ) -> list[dict[str, Any]]:
        """Return per-(app, domain) rows with strictly positive activity since checkpoint."""
        marked_at = int(snapshot["marked_at"])
        base_pairs: dict[str, dict[str, int]] = snapshot.get("pairs") or {}
        scope_sql, scope_params = self._app_scope_clause(scope, "a")

        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT
                    a.id AS app_id, a.exe_name, a.exe_path, a.parent_exe_name,
                    a.first_seen_at, a.last_seen_at, a.is_trusted_app,
                    d.id AS domain_id, d.domain, d.etld_plus_one, d.is_ip_literal,
                    d.first_seen_at AS domain_first_seen_at, d.last_seen_at AS domain_last_seen_at,
                    COALESCE(b.trust_status, 'unreviewed') AS trust_status,
                    COALESCE(b.notes, '') AS notes,
                    COALESCE(SUM(r.bytes_out), 0) AS bytes_out,
                    COALESCE(SUM(r.bytes_in), 0) AS bytes_in,
                    COALESCE(SUM(r.conn_count), 0) AS conn_count,
                    COALESCE(SUM(r.idle_bytes_out), 0) AS idle_bytes_out
                FROM traffic_rollups r
                JOIN apps a ON a.id = r.app_id
                JOIN domains d ON d.id = r.domain_id
                LEFT JOIN app_domain_baselines b
                    ON b.app_id = r.app_id AND b.domain_id = r.domain_id
                WHERE {scope_sql}
                GROUP BY a.id, d.id
                """,
                scope_params,
            ).fetchall()

            # Pull categories/tags/keys from buckets at or after the checkpoint's bucket
            bucket_floor = (marked_at // 900) * 900
            meta_rows = self._conn.execute(
                f"""
                SELECT r.app_id, r.domain_id, r.dest_port, r.protocol, r.inspection_mode,
                       r.categories_json, r.schema_keys_json, r.sensitive_tags_json, r.sample_endpoints_json
                FROM traffic_rollups r
                JOIN apps a ON a.id = r.app_id
                WHERE r.bucket_start >= ? AND {scope_sql}
                """,
                (bucket_floor, *scope_params),
            ).fetchall()

        meta_map: dict[tuple[int, int], dict[str, Any]] = {}
        for m in meta_rows:
            k = (int(m["app_id"]), int(m["domain_id"]))
            entry = meta_map.setdefault(
                k,
                {
                    "ports": set(),
                    "protocols": set(),
                    "inspection_modes": set(),
                    "categories": {},
                    "schema_keys": set(),
                    "sensitive_tags": {},
                    "sample_endpoints": set(),
                },
            )
            entry["ports"].add(int(m["dest_port"]))
            entry["protocols"].add(m["protocol"])
            entry["inspection_modes"].add(m["inspection_mode"])
            for ck, cv in json.loads(m["categories_json"] or "{}").items():
                entry["categories"][ck] = entry["categories"].get(ck, 0) + int(cv)
            for sk, sv in json.loads(m["sensitive_tags_json"] or "{}").items():
                entry["sensitive_tags"][sk] = entry["sensitive_tags"].get(sk, 0) + int(sv)
            for key in json.loads(m["schema_keys_json"] or "[]"):
                entry["schema_keys"].add(key)
            for ep in json.loads(m["sample_endpoints_json"] or "[]"):
                entry["sample_endpoints"].add(ep)

        active: list[dict[str, Any]] = []
        for r in rows:
            aid = int(r["app_id"])
            did = int(r["domain_id"])
            base = base_pairs.get(f"{aid}:{did}", {})
            d_out = max(0, int(r["bytes_out"]) - int(base.get("bytes_out", 0)))
            d_in = max(0, int(r["bytes_in"]) - int(base.get("bytes_in", 0)))
            d_conns = max(0, int(r["conn_count"]) - int(base.get("conn_count", 0)))
            d_idle = max(0, int(r["idle_bytes_out"]) - int(base.get("idle_bytes_out", 0)))
            # Keep ONLY pairs that actually sent data or opened a new connection after checkpoint
            if d_out == 0 and d_conns == 0:
                continue
            meta = meta_map.get((aid, did), {})
            active.append(
                {
                    "app_id": aid,
                    "exe_name": r["exe_name"],
                    "exe_path": r["exe_path"],
                    "parent_exe_name": r["parent_exe_name"],
                    "first_seen_at": int(r["first_seen_at"]),
                    "last_seen_at": int(r["last_seen_at"]),
                    "is_trusted_app": int(r["is_trusted_app"]),
                    "domain_id": did,
                    "domain": r["domain"],
                    "etld_plus_one": r["etld_plus_one"],
                    "is_ip_literal": bool(r["is_ip_literal"]),
                    "domain_first_seen_at": int(r["domain_first_seen_at"]),
                    "domain_last_seen_at": int(r["domain_last_seen_at"]),
                    "trust_status": r["trust_status"],
                    "notes": r["notes"],
                    "bytes_out": d_out,
                    "bytes_in": d_in,
                    "conn_count": d_conns,
                    "idle_bytes_out": d_idle,
                    "ports": sorted(meta.get("ports", set())),
                    "protocols": sorted(meta.get("protocols", set())),
                    "inspection_modes": sorted(meta.get("inspection_modes", set())),
                    "categories": dict(meta.get("categories", {})),
                    "schema_keys": sorted(meta.get("schema_keys", set()))[:150],
                    "sensitive_tags": dict(meta.get("sensitive_tags", {})),
                    "sample_endpoints": sorted(meta.get("sample_endpoints", set()))[:30],
                }
            )
        return active

    def get_overview_since_checkpoint(
        self, snapshot: dict[str, Any], scope: str = "apps"
    ) -> dict[str, Any]:
        marked_at = int(snapshot["marked_at"])
        now = int(time.time())
        deltas = self._compute_checkpoint_deltas(snapshot, scope=scope)

        by_app: dict[int, dict[str, Any]] = {}
        unique_doms: set[int] = set()
        categories: dict[str, int] = {}
        sensitive_tags: dict[str, int] = {}
        total_out = 0
        total_in = 0
        total_conns = 0
        total_idle = 0
        deep_buckets = 0
        passive_buckets = 0

        for d in deltas:
            total_out += d["bytes_out"]
            total_in += d["bytes_in"]
            total_conns += d["conn_count"]
            total_idle += d["idle_bytes_out"]
            unique_doms.add(d["domain_id"])
            if "deep" in d["inspection_modes"]:
                deep_buckets += 1
            else:
                passive_buckets += 1
            for k, v in d["categories"].items():
                categories[k] = categories.get(k, 0) + int(v)
            for k, v in d["sensitive_tags"].items():
                sensitive_tags[k] = sensitive_tags.get(k, 0) + int(v)

            a = by_app.setdefault(
                d["app_id"],
                {
                    "id": d["app_id"],
                    "exe_name": d["exe_name"],
                    "exe_path": d["exe_path"],
                    "bytes_out": 0,
                    "bytes_in": 0,
                    "conn_count": 0,
                    "unique_domains": 0,
                    "deep_buckets": 0,
                },
            )
            a["bytes_out"] += d["bytes_out"]
            a["bytes_in"] += d["bytes_in"]
            a["conn_count"] += d["conn_count"]
            a["unique_domains"] += 1
            if "deep" in d["inspection_modes"]:
                a["deep_buckets"] += 1

        apps_vals = list(by_app.values())
        top_vol = sorted(apps_vals, key=lambda x: x["bytes_out"], reverse=True)[:10]
        top_dom = sorted(
            apps_vals, key=lambda x: (x["unique_domains"], x["bytes_out"]), reverse=True
        )[:10]

        # Timeline deltas from checkpoint bucket onward
        bucket_floor = (marked_at // 900) * 900
        base_buckets: dict[str, dict[str, int]] = snapshot.get("buckets") or {}
        scope_sql, scope_params = self._app_scope_clause(scope, "a")
        with self._lock:
            b_rows = self._conn.execute(
                f"""
                SELECT r.bucket_start, r.app_id,
                       COALESCE(SUM(r.bytes_out), 0) AS bytes_out,
                       COALESCE(SUM(r.bytes_in), 0) AS bytes_in,
                       COALESCE(SUM(r.idle_bytes_out), 0) AS idle_bytes_out,
                       COALESCE(SUM(r.conn_count), 0) AS conn_count
                FROM traffic_rollups r
                JOIN apps a ON a.id = r.app_id
                WHERE r.bucket_start >= ? AND {scope_sql}
                GROUP BY r.bucket_start, r.app_id
                ORDER BY r.bucket_start ASC
                """,
                (bucket_floor, *scope_params),
            ).fetchall()

            alerts = [
                a
                for a in self.list_alerts(include_acknowledged=False, limit=30, scope=scope)
                if int(a["created_at"]) >= marked_at
            ]

        tl_by_bucket: dict[int, dict[str, int]] = {}
        for br in b_rows:
            bs = int(br["bucket_start"])
            aid = int(br["app_id"])
            base = base_buckets.get(f"{bs}:{aid}", {})
            bo = max(0, int(br["bytes_out"]) - int(base.get("bytes_out", 0)))
            bi = max(0, int(br["bytes_in"]) - int(base.get("bytes_in", 0)))
            io = max(0, int(br["idle_bytes_out"]) - int(base.get("idle_bytes_out", 0)))
            cc = max(0, int(br["conn_count"]) - int(base.get("conn_count", 0)))
            if bo == 0 and cc == 0:
                continue
            slot = tl_by_bucket.setdefault(
                bs,
                {"bucket_start": bs, "bytes_out": 0, "bytes_in": 0, "idle_bytes_out": 0, "conn_count": 0},
            )
            slot["bytes_out"] += bo
            slot["bytes_in"] += bi
            slot["idle_bytes_out"] += io
            slot["conn_count"] += cc

        timeline = [tl_by_bucket[k] for k in sorted(tl_by_bucket.keys())]

        return {
            "window": {"since": marked_at, "until": now},
            "scope": scope,
            "checkpoint": {"marked_at": marked_at},
            "totals": {
                "bytes_out": total_out,
                "bytes_in": total_in,
                "conn_count": total_conns,
                "idle_bytes_out": total_idle,
                "active_apps": len(by_app),
                "unique_domains": len(unique_doms),
                "unacknowledged_alerts": len(alerts),
                "deep_buckets": deep_buckets,
                "passive_buckets": passive_buckets,
            },
            "top_apps_by_volume": top_vol,
            "top_apps_by_domains": top_dom,
            "categories": dict(sorted(categories.items(), key=lambda kv: kv[1], reverse=True)),
            "sensitive_tags": dict(
                sorted(sensitive_tags.items(), key=lambda kv: kv[1], reverse=True)
            ),
            "timeline": timeline,
            "alerts": alerts,
        }

    def list_apps_since_checkpoint(
        self, snapshot: dict[str, Any], search: str = "", scope: str = "apps"
    ) -> list[dict[str, Any]]:
        deltas = self._compute_checkpoint_deltas(snapshot, scope=scope)
        needle = search.strip().lower()
        by_app: dict[int, dict[str, Any]] = {}
        for d in deltas:
            if needle and needle not in d["exe_name"].lower() and needle not in d["exe_path"].lower():
                continue
            entry = by_app.setdefault(
                d["app_id"],
                {
                    "id": d["app_id"],
                    "exe_name": d["exe_name"],
                    "exe_path": d["exe_path"],
                    "parent_exe_name": d["parent_exe_name"],
                    "first_seen_at": d["first_seen_at"],
                    "last_seen_at": d["last_seen_at"],
                    "is_trusted_app": d["is_trusted_app"],
                    "bytes_out": 0,
                    "bytes_in": 0,
                    "conn_count": 0,
                    "idle_bytes_out": 0,
                    "unique_domains": 0,
                    "categories": {},
                    "sensitive_tags": {},
                    "inspection_modes": set(),
                },
            )
            entry["bytes_out"] += d["bytes_out"]
            entry["bytes_in"] += d["bytes_in"]
            entry["conn_count"] += d["conn_count"]
            entry["idle_bytes_out"] += d["idle_bytes_out"]
            entry["unique_domains"] += 1
            for k, v in d["categories"].items():
                entry["categories"][k] = entry["categories"].get(k, 0) + int(v)
            for k, v in d["sensitive_tags"].items():
                entry["sensitive_tags"][k] = entry["sensitive_tags"].get(k, 0) + int(v)
            for m in d["inspection_modes"]:
                entry["inspection_modes"].add(m)

        out = []
        for entry in by_app.values():
            entry["inspection_modes"] = sorted(entry["inspection_modes"])
            out.append(entry)
        out.sort(key=lambda x: (x["bytes_out"], x["conn_count"]), reverse=True)
        return out

    def get_app_detail_since_checkpoint(
        self, app_id: int, snapshot: dict[str, Any]
    ) -> dict[str, Any] | None:
        with self._lock:
            app = self._conn.execute("SELECT * FROM apps WHERE id=?", (app_id,)).fetchone()
            if not app:
                return None
        deltas = [
            d
            for d in self._compute_checkpoint_deltas(snapshot, scope="all")
            if d["app_id"] == app_id
        ]
        deltas.sort(key=lambda x: (x["bytes_out"], x["conn_count"]), reverse=True)
        all_cats: dict[str, int] = {}
        all_sens: dict[str, int] = {}
        for d in deltas:
            for k, v in d["categories"].items():
                all_cats[k] = all_cats.get(k, 0) + int(v)
            for k, v in d["sensitive_tags"].items():
                all_sens[k] = all_sens.get(k, 0) + int(v)
        return {
            "app": dict(app),
            "summary": {
                "bytes_out": sum(d["bytes_out"] for d in deltas),
                "bytes_in": sum(d["bytes_in"] for d in deltas),
                "conn_count": sum(d["conn_count"] for d in deltas),
                "unique_domains": len(deltas),
                "categories": all_cats,
                "sensitive_tags": all_sens,
            },
            "domains": deltas,
            "alerts": [],
        }

    def list_domains_since_checkpoint(
        self, snapshot: dict[str, Any], search: str = "", scope: str = "apps"
    ) -> list[dict[str, Any]]:
        deltas = self._compute_checkpoint_deltas(snapshot, scope=scope)
        needle = search.strip().lower()
        by_dom: dict[int, dict[str, Any]] = {}
        for d in deltas:
            if needle and needle not in d["domain"].lower():
                continue
            entry = by_dom.setdefault(
                d["domain_id"],
                {
                    "id": d["domain_id"],
                    "domain": d["domain"],
                    "etld_plus_one": d["etld_plus_one"],
                    "is_ip_literal": d["is_ip_literal"],
                    "first_seen_at": d["domain_first_seen_at"],
                    "last_seen_at": d["domain_last_seen_at"],
                    "bytes_out": 0,
                    "bytes_in": 0,
                    "conn_count": 0,
                    "app_count": 0,
                    "categories": {},
                    "sensitive_tags": {},
                    "inspection_modes": set(),
                },
            )
            entry["bytes_out"] += d["bytes_out"]
            entry["bytes_in"] += d["bytes_in"]
            entry["conn_count"] += d["conn_count"]
            entry["app_count"] += 1
            for k, v in d["categories"].items():
                entry["categories"][k] = entry["categories"].get(k, 0) + int(v)
            for k, v in d["sensitive_tags"].items():
                entry["sensitive_tags"][k] = entry["sensitive_tags"].get(k, 0) + int(v)
            for m in d["inspection_modes"]:
                entry["inspection_modes"].add(m)

        out = []
        for entry in by_dom.values():
            entry["inspection_modes"] = sorted(entry["inspection_modes"])
            out.append(entry)
        out.sort(key=lambda x: (x["bytes_out"], x["conn_count"]), reverse=True)
        return out

    def get_domain_detail_since_checkpoint(
        self, domain_id: int, snapshot: dict[str, Any]
    ) -> dict[str, Any] | None:
        with self._lock:
            dom = self._conn.execute("SELECT * FROM domains WHERE id=?", (domain_id,)).fetchone()
            if not dom:
                return None
        deltas = [
            d
            for d in self._compute_checkpoint_deltas(snapshot, scope="all")
            if d["domain_id"] == domain_id
        ]
        deltas.sort(key=lambda x: (x["bytes_out"], x["conn_count"]), reverse=True)
        modes: set[str] = set()
        for d in deltas:
            modes.update(d["inspection_modes"])
        return {
            "domain": dict(dom),
            "summary": {
                "bytes_out": sum(d["bytes_out"] for d in deltas),
                "bytes_in": sum(d["bytes_in"] for d in deltas),
                "conn_count": sum(d["conn_count"] for d in deltas),
                "app_count": len(deltas),
                "inspection_modes": sorted(modes),
            },
            "apps": deltas,
        }

    def _aggregate_tags_by_group(
        self, col: str, ids: list[int], since: int, until: int, scope: str = "all"
    ) -> dict[int, dict[str, Any]]:
        if not ids:
            return {}
        if col not in ("app_id", "domain_id"):
            raise ValueError("Invalid group column")
        placeholders = ",".join("?" for _ in ids)
        scope_sql, scope_params = self._app_scope_clause(scope, "a")
        rows = self._conn.execute(
            f"""
            SELECT r.{col} AS gid, r.categories_json, r.sensitive_tags_json, r.inspection_mode
            FROM traffic_rollups r
            JOIN apps a ON a.id = r.app_id
            WHERE r.{col} IN ({placeholders}) AND r.bucket_start >= ? AND r.bucket_start <= ? AND {scope_sql}
            """,
            (*ids, since, until, *scope_params),
        ).fetchall()
        out: dict[int, dict[str, Any]] = {}
        for row in rows:
            gid = int(row["gid"])
            entry = out.setdefault(
                gid, {"categories": {}, "sensitive_tags": {}, "inspection_modes": set()}
            )
            entry["inspection_modes"].add(row["inspection_mode"])
            for k, v in json.loads(row["categories_json"] or "{}").items():
                entry["categories"][k] = entry["categories"].get(k, 0) + int(v)
            for k, v in json.loads(row["sensitive_tags_json"] or "{}").items():
                entry["sensitive_tags"][k] = entry["sensitive_tags"].get(k, 0) + int(v)
        for entry in out.values():
            entry["inspection_modes"] = sorted(entry["inspection_modes"])
        return out
