"""Anomaly and first-seen alert engine ("Attention Needed" feed).

Detects:
1. First-time application going online (`new_app`)
2. First-seen domain for an existing application (`new_app_domain`)
3. Background outbound traffic while user is idle (`idle_traffic`)
4. Sudden upload volume spikes vs rolling 7-day baseline (`upload_spike`)
5. Sensitive data tags triggered in outbound payloads (`sensitive_data`)
"""

from __future__ import annotations

from typing import Any

from netmanager.db.store import RollupStore


def format_bytes(num: int) -> str:
    n = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024.0 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024.0
    return f"{num} B"


class AnomalyEngine:
    """Evaluates flushed rollup events against historical baselines and trust settings."""

    def __init__(self, store: RollupStore) -> None:
        self.store = store

    def evaluate_events(self, events: list[dict[str, Any]]) -> int:
        if not events:
            return 0
        settings = self.store.get_settings()
        spike_mult = float(settings.get("upload_spike_multiplier", 3.0))
        spike_min_bytes = int(settings.get("upload_spike_min_bytes", 5 * 1024 * 1024))
        browser_exes = set(self.store.get_browser_exes())
        created = 0

        for ev in events:
            app_id = ev["app_id"]
            domain_id = ev["domain_id"]
            exe_name = ev["exe_name"]
            domain = ev["domain"]
            bucket_start = ev["bucket_start"]
            trust_status = ev["trust_status"]
            is_browser = (exe_name or "").strip().lower() in browser_exes
            is_expected = trust_status == "expected" or is_browser

            # 1. First-time app going online
            if ev["is_new_app"] and not is_expected:
                if self.store.record_alert(
                    severity="medium",
                    alert_type="new_app",
                    app_id=app_id,
                    domain_id=domain_id,
                    bucket_start=bucket_start,
                    title=f"First-time app online: {exe_name}",
                    summary=f"{exe_name} contacted the internet for the first time (initial destination: {domain}).",
                    details={
                        "exe_path": ev["exe_path"],
                        "domain": domain,
                        "dest_port": ev["dest_port"],
                        "protocol": ev["protocol"],
                    },
                    dedup_key=f"new_app:{app_id}",
                ):
                    created += 1

            # 2. First-seen domain for an existing app
            elif ev["is_new_pair"] and not is_expected:
                if self.store.record_alert(
                    severity="info",
                    alert_type="new_app_domain",
                    app_id=app_id,
                    domain_id=domain_id,
                    bucket_start=bucket_start,
                    title=f"New domain for {exe_name}: {domain}",
                    summary=f"{exe_name} contacted {domain} for the first time ({format_bytes(ev['bytes_out_delta'])} out).",
                    details={
                        "domain": domain,
                        "dest_port": ev["dest_port"],
                        "protocol": ev["protocol"],
                    },
                    dedup_key=f"new_pair:{app_id}:{domain_id}",
                ):
                    created += 1

            # 3. Background traffic while user is idle (suppress for trusted 'expected' pairs)
            if ev["idle_bytes_out"] >= 4096 and not is_expected:
                day_bucket = bucket_start // 86400
                if self.store.record_alert(
                    severity="medium",
                    alert_type="idle_traffic",
                    app_id=app_id,
                    domain_id=domain_id,
                    bucket_start=bucket_start,
                    title=f"Idle background upload: {exe_name} -> {domain}",
                    summary=f"{exe_name} sent {format_bytes(ev['idle_bytes_out'])} to {domain} while the PC was idle.",
                    details={
                        "idle_bytes_out": ev["idle_bytes_out"],
                        "idle_conn_count": ev["idle_conn_count"],
                    },
                    dedup_key=f"idle:{app_id}:{domain_id}:{day_bucket}",
                ):
                    created += 1

            # 4. Upload spike vs rolling 7-day average per 15-min bucket (always checked, even for expected pairs)
            bucket_out = int(ev["bucket_bytes_out"])
            if bucket_out >= spike_min_bytes:
                avg_bytes, prior_buckets = self.store.get_app_rolling_avg_bucket_bytes(
                    app_id, bucket_start
                )
                if prior_buckets >= 3 and avg_bytes > 0 and bucket_out >= (avg_bytes * spike_mult):
                    ratio = round(bucket_out / avg_bytes, 1)
                    if self.store.record_alert(
                        severity="high",
                        alert_type="upload_spike",
                        app_id=app_id,
                        domain_id=domain_id,
                        bucket_start=bucket_start,
                        title=f"Upload spike ({ratio}x baseline): {exe_name}",
                        summary=(
                            f"{exe_name} uploaded {format_bytes(bucket_out)} to {domain} in 15 min "
                            f"(7-day avg: {format_bytes(int(avg_bytes))}/15m)."
                        ),
                        details={
                            "bucket_bytes_out": bucket_out,
                            "baseline_avg_bytes": int(avg_bytes),
                            "multiplier": ratio,
                        },
                        dedup_key=f"spike:{app_id}:{bucket_start}",
                    ):
                        created += 1

            # 5. Sensitive data tags triggered (never suppressed, even if app-domain is expected)
            sensitive_tags: dict[str, int] = ev.get("sensitive_tags") or {}
            if sensitive_tags:
                high_risk_tags = {
                    "jwt_token",
                    "api_key_or_bearer",
                    "high_entropy_secret",
                    "machine_hardware_id",
                }
                is_plaintext = ev["inspection_mode"] == "passive" and ev["dest_port"] == 80
                severity = (
                    "high"
                    if (is_plaintext or any(t in high_risk_tags for t in sensitive_tags))
                    else "medium"
                )
                tag_list = ", ".join(sorted(sensitive_tags.keys()))
                day_bucket = bucket_start // 86400
                transport_note = " over UNENCRYPTED HTTP" if is_plaintext else ""
                if self.store.record_alert(
                    severity=severity,
                    alert_type="sensitive_data",
                    app_id=app_id,
                    domain_id=domain_id,
                    bucket_start=bucket_start,
                    title=f"Sensitive data sent by {exe_name} to {domain}",
                    summary=f"Detected [{tag_list}] in outbound payload to {domain}{transport_note}.",
                    details={
                        "tags": sensitive_tags,
                        "masked_samples": ev.get("sensitive_samples", [])[:5],
                        "plaintext_http": is_plaintext,
                    },
                    dedup_key=f"sensitive:{app_id}:{domain_id}:{day_bucket}:{tag_list}",
                ):
                    created += 1

        return created
