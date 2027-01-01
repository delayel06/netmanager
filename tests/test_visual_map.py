"""Tests for Visual Map API (eTLD+1 company grouping, shared trackers, Sankey, Heatmap, Watch mode)."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from netmanager.api.app import create_app
from netmanager.config import NetManagerConfig

TEST_TOKEN = "visual-map-test-token-123456"
TEST_HOST = "127.0.0.1:8765"
TEST_ORIGIN = "http://127.0.0.1:8765"


def _headers() -> dict[str, str]:
    return {
        "Host": TEST_HOST,
        "Origin": TEST_ORIGIN,
        "Sec-Fetch-Site": "same-origin",
        "Authorization": f"Bearer {TEST_TOKEN}",
    }


def test_visual_map_grouping_shared_companies_sankey_and_checkpoint(tmp_path: Path):
    cfg = NetManagerConfig(data_dir=tmp_path / "data", capture_mode="none")
    app = create_app(cfg, session_token=TEST_TOKEN)

    with TestClient(app, base_url=TEST_ORIGIN) as client:
        h = _headers()

        # Ingest 2 installed apps sharing googleapis.com, plus multi-subdomain spotify.com
        r = client.post(
            "/api/internal/ingest",
            headers=h,
            json={
                "observations": [
                    {
                        "exe_path": r"c:\apps\spotify.exe",
                        "exe_name": "spotify.exe",
                        "domain": "gew1-spclient.spotify.com",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "passive",
                        "bytes_out": 40_000,
                        "conn_increment": 3,
                        "category": "Media/Streaming",
                    },
                    {
                        "exe_path": r"c:\apps\spotify.exe",
                        "exe_name": "spotify.exe",
                        "domain": "api-partner.spotify.com",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "deep",
                        "bytes_out": 15_000,
                        "conn_increment": 2,
                        "is_idle": True,
                        "category": "Telemetry/Analytics",
                        "schema_keys": ["device_id", "os_version"],
                        "sensitive_tags": ["machine_hardware_id"],
                    },
                    {
                        "exe_path": r"c:\apps\spotify.exe",
                        "exe_name": "spotify.exe",
                        "domain": "metrics.googleapis.com",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "passive",
                        "bytes_out": 5_000,
                        "conn_increment": 1,
                        "category": "Telemetry/Analytics",
                    },
                    {
                        "exe_path": r"c:\apps\code.exe",
                        "exe_name": "code.exe",
                        "domain": "update.googleapis.com",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "passive",
                        "bytes_out": 12_000,
                        "conn_increment": 2,
                        "category": "API JSON",
                    },
                ]
            },
        )
        assert r.status_code == 200

        res = client.get("/api/map?hours=24", headers=h)
        assert res.status_code == 200
        m = res.json()

        # 2 apps, 2 root companies (spotify.com & googleapis.com), 1 shared (googleapis.com)
        assert m["summary"]["apps"] == 2
        assert m["summary"]["companies"] == 2
        assert m["summary"]["shared_companies"] == 1

        by_comp = {c["company"]: c for c in m["companies"]}
        assert by_comp["googleapis.com"]["shared"] is True
        assert by_comp["googleapis.com"]["app_count"] == 2
        assert by_comp["spotify.com"]["shared"] is False
        assert len(by_comp["spotify.com"]["subdomains"]) == 2
        assert by_comp["spotify.com"]["bytes_out"] == 55_000
        assert by_comp["spotify.com"]["has_sensitive"] is True

        # Sankey populated
        assert set(m["sankey"]["apps"]) == {"spotify.exe", "code.exe"}
        assert len(m["sankey"]["app_to_cat"]) >= 2
        assert len(m["sankey"]["cat_to_company"]) >= 2

        # Heatmap populated with idle tracking
        assert len(m["heatmap"]["rows"]) == 2
        spot_row = next(r for r in m["heatmap"]["rows"] if r["exe_name"] == "spotify.exe")
        assert sum(c["idle_bytes_out"] for c in spot_row["cells"]) == 15_000

        # Watch from now filters /api/map cleanly to only subsequent senders
        assert client.post("/api/checkpoint/mark", headers=h).status_code == 200
        m_zero = client.get("/api/map?hours=24&checkpoint=true", headers=h).json()
        assert m_zero["summary"]["apps"] == 0
        assert m_zero["edges"] == []

        client.post(
            "/api/internal/ingest",
            headers=h,
            json={
                "observations": [
                    {
                        "exe_path": r"c:\apps\code.exe",
                        "exe_name": "code.exe",
                        "domain": "update.googleapis.com",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "passive",
                        "bytes_out": 2_500,
                        "conn_increment": 0,
                    }
                ]
            },
        )
        m_after = client.get("/api/map?hours=24&checkpoint=true", headers=h).json()
        assert m_after["summary"]["apps"] == 1
        assert m_after["apps"][0]["label"] == "code.exe"
        assert m_after["apps"][0]["bytes_out"] == 2_500
