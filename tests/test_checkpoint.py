"""Tests for exact point-in-time checkpoint ('Watch from now') delta tracking."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from netmanager.api.app import create_app
from netmanager.config import NetManagerConfig

TEST_TOKEN = "checkpoint-test-token-123456"
TEST_HOST = "127.0.0.1:8765"
TEST_ORIGIN = "http://127.0.0.1:8765"


def _headers() -> dict[str, str]:
    return {
        "Host": TEST_HOST,
        "Origin": TEST_ORIGIN,
        "Sec-Fetch-Site": "same-origin",
        "Authorization": f"Bearer {TEST_TOKEN}",
    }


def test_watch_from_now_shows_only_subsequent_senders_with_exact_deltas(tmp_path: Path):
    cfg = NetManagerConfig(data_dir=tmp_path / "data", capture_mode="none")
    app = create_app(cfg, session_token=TEST_TOKEN)

    with TestClient(app, base_url=TEST_ORIGIN) as client:
        h = _headers()

        # 1. Both quiet_app.exe and chatty_app.exe send data BEFORE the checkpoint
        r1 = client.post(
            "/api/internal/ingest",
            headers=h,
            json={
                "observations": [
                    {
                        "exe_path": r"c:\apps\quiet_app.exe",
                        "exe_name": "quiet_app.exe",
                        "domain": "api.quiet.example",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "passive",
                        "bytes_out": 50_000,
                        "conn_increment": 3,
                    },
                    {
                        "exe_path": r"c:\apps\chatty_app.exe",
                        "exe_name": "chatty_app.exe",
                        "domain": "telemetry.chatty.example",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "passive",
                        "bytes_out": 100_000,
                        "conn_increment": 4,
                    },
                ]
            },
        )
        assert r1.status_code == 200

        # 2. User clicks "Watch from now"
        r_mark = client.post("/api/checkpoint/mark", headers=h)
        assert r_mark.status_code == 200
        assert r_mark.json()["ok"] is True

        # Immediately after clicking: nothing has sent data yet
        ov0 = client.get("/api/overview?hours=24&checkpoint=true", headers=h).json()
        assert ov0["totals"]["active_apps"] == 0
        assert ov0["totals"]["bytes_out"] == 0
        assert client.get("/api/apps?hours=24&checkpoint=true", headers=h).json()["apps"] == []
        assert client.get("/api/domains?hours=24&checkpoint=true", headers=h).json()["domains"] == []

        # 3. Only chatty_app.exe continues sending 8,500 bytes on an existing open socket (conn_increment=0)
        client.post(
            "/api/internal/ingest",
            headers=h,
            json={
                "observations": [
                    {
                        "exe_path": r"c:\apps\chatty_app.exe",
                        "exe_name": "chatty_app.exe",
                        "domain": "telemetry.chatty.example",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "passive",
                        "bytes_out": 8_500,
                        "bytes_in": 1_200,
                        "conn_increment": 0,
                    }
                ]
            },
        )

        # Checkpoint view shows ONLY chatty_app.exe with exact delta 8,500 B (not 108,500 B!)
        ov1 = client.get("/api/overview?hours=24&checkpoint=true", headers=h).json()
        assert ov1["totals"]["active_apps"] == 1
        assert ov1["totals"]["unique_domains"] == 1
        assert ov1["totals"]["bytes_out"] == 8_500
        assert ov1["totals"]["bytes_in"] == 1_200

        apps_cp = client.get("/api/apps?hours=24&checkpoint=true", headers=h).json()["apps"]
        assert [a["exe_name"] for a in apps_cp] == ["chatty_app.exe"]
        assert apps_cp[0]["bytes_out"] == 8_500

        # App detail in checkpoint mode shows exact delta too
        app_det = client.get(f"/api/apps/{apps_cp[0]['id']}?hours=24&checkpoint=true", headers=h).json()
        assert app_det["summary"]["bytes_out"] == 8_500
        assert app_det["domains"][0]["bytes_out"] == 8_500

        # Full 24h history remains intact (both apps + full 158,500 B)
        ov_full = client.get("/api/overview?hours=24", headers=h).json()
        assert ov_full["totals"]["active_apps"] == 2
        assert ov_full["totals"]["bytes_out"] == 158_500

        # 4. Exit watch clears checkpoint cleanly
        assert client.post("/api/checkpoint/clear", headers=h).status_code == 200
        st = client.get("/api/status", headers=h).json()
        assert st["checkpoint"]["active"] is False
