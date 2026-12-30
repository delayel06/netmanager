"""Tests for SQLite WAL rollups, anomaly/first-seen detection, trust allowlist, and purge."""

from __future__ import annotations

import time
from pathlib import Path

from netmanager.aggregator.rollup_worker import RollupWorker, TrafficObservation
from netmanager.db.store import RollupStore


def test_rollups_anomalies_and_trust_controls(tmp_path: Path):
    store = RollupStore(tmp_path / "test.db")
    worker = RollupWorker(store, bucket_seconds=900, flush_interval_seconds=60.0)
    now = int(time.time())
    bucket_now = (now // 900) * 900

    # 1. First-time app contacts domain while idle -> triggers new_app + idle_traffic alerts
    worker.observe(
        TrafficObservation(
            exe_path=r"c:\program files\unknown\updater.exe",
            exe_name="updater.exe",
            parent_exe_name="services.exe",
            sample_cmdline="updater.exe --check",
            domain="telemetry.vendor.com",
            dest_port=443,
            protocol="TCP",
            inspection_mode="deep",
            bytes_out=12000,
            bytes_in=2000,
            conn_increment=2,
            is_idle=True,
            category="Telemetry/Analytics",
            schema_keys=["os_version", "device_id"],
            sensitive_tags=["machine_hardware_id"],
            sensitive_samples=[{"tag": "machine_hardware_id", "preview": "Field 'device_id' sent", "location": "schema_key"}],
            endpoint_label="POST /v1/telemetry",
            timestamp=bucket_now,
        )
    )
    worker.flush_now()

    alerts = store.list_alerts(include_acknowledged=False)
    alert_types = {a["alert_type"] for a in alerts}
    assert "new_app" in alert_types
    assert "idle_traffic" in alert_types
    assert "sensitive_data" in alert_types

    # 2. Existing app contacts a second domain -> triggers new_app_domain
    worker.observe(
        TrafficObservation(
            exe_path=r"c:\program files\unknown\updater.exe",
            exe_name="updater.exe",
            parent_exe_name="services.exe",
            sample_cmdline="",
            domain="cdn.vendor.com",
            dest_port=443,
            protocol="TCP",
            inspection_mode="passive",
            bytes_out=5000,
            bytes_in=15000,
            conn_increment=1,
            category="Encrypted (Opaque/Uninspected)",
            timestamp=bucket_now,
        )
    )
    worker.flush_now()
    alert_types_2 = {a["alert_type"] for a in store.list_alerts(include_acknowledged=False)}
    assert "new_app_domain" in alert_types_2

    # 3. Mark (updater.exe, telemetry.vendor.com) as Known / Expected -> fades routine alerts
    apps = store.list_apps(now - 3600, now + 3600)
    assert len(apps) == 1
    app_id = apps[0]["id"]
    detail = store.get_app_detail(app_id, now - 3600, now + 3600)
    assert detail is not None
    tel_dom = next(d for d in detail["domains"] if d["domain"] == "telemetry.vendor.com")
    assert "device_id" in tel_dom["schema_keys"]
    store.set_pair_trust(app_id, tel_dom["domain_id"], "expected", "Reviewed vendor telemetry")

    remaining = store.list_alerts(include_acknowledged=False)
    # Routine new_app / idle_traffic for the trusted pair were auto-acknowledged, sensitive_data stays visible
    assert not any(a["alert_type"] == "idle_traffic" and a["domain"] == "telemetry.vendor.com" for a in remaining)
    assert any(a["alert_type"] == "sensitive_data" for a in remaining)

    # 4. Upload spike vs rolling baseline
    store.update_settings({"upload_spike_min_bytes": 100_000, "upload_spike_multiplier": 3.0})
    for i in range(1, 5):
        worker.observe(
            TrafficObservation(
                exe_path=r"c:\program files\unknown\updater.exe",
                exe_name="updater.exe",
                parent_exe_name="",
                sample_cmdline="",
                domain="telemetry.vendor.com",
                dest_port=443,
                protocol="TCP",
                inspection_mode="passive",
                bytes_out=20_000,
                conn_increment=1,
                timestamp=bucket_now - i * 3600,
            )
        )
    worker.flush_now()
    # Now inject a 200 KB spike in a new bucket (> 3x 20 KB avg and >= 100 KB floor)
    worker.observe(
        TrafficObservation(
            exe_path=r"c:\program files\unknown\updater.exe",
            exe_name="updater.exe",
            parent_exe_name="",
            sample_cmdline="",
            domain="telemetry.vendor.com",
            dest_port=443,
            protocol="TCP",
            inspection_mode="passive",
            bytes_out=200_000,
            conn_increment=1,
            timestamp=bucket_now + 900,
        )
    )
    worker.flush_now()
    assert any(a["alert_type"] == "upload_spike" for a in store.list_alerts(include_acknowledged=False))

    # 5. Purge all data wipes everything cleanly
    store.purge_all_data()
    assert store.list_apps(now - 86400, now + 86400) == []
    assert store.list_alerts(include_acknowledged=True) == []
    store.close()
