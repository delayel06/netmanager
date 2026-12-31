"""Tests for localhost hardening, API endpoints, bypass validation, reports, and offline guarantees."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from netmanager.api.app import create_app
from netmanager.config import NetManagerConfig, ensure_loopback_host, validate_loopback_url

TEST_TOKEN = "test-session-token-9f8e7d6c5b4a"
TEST_HOST = "127.0.0.1:8765"
TEST_ORIGIN = "http://127.0.0.1:8765"


def _make_client(tmp_path: Path) -> TestClient:
    cfg = NetManagerConfig(data_dir=tmp_path / "data", capture_mode="none")
    app = create_app(cfg, session_token=TEST_TOKEN)
    return TestClient(app, base_url=TEST_ORIGIN)


def _auth_headers() -> dict[str, str]:
    return {
        "Host": TEST_HOST,
        "Origin": TEST_ORIGIN,
        "Sec-Fetch-Site": "same-origin",
        "Authorization": f"Bearer {TEST_TOKEN}",
    }


def test_loopback_config_enforcement():
    assert ensure_loopback_host("127.0.0.1") == "127.0.0.1"
    with pytest.raises(ValueError):
        ensure_loopback_host("0.0.0.0")
    with pytest.raises(ValueError):
        ensure_loopback_host("192.168.1.50")

    assert validate_loopback_url("http://127.0.0.1:11434") == "http://127.0.0.1:11434"
    assert validate_loopback_url("http://localhost:11434/") == "http://localhost:11434"
    with pytest.raises(ValueError):
        validate_loopback_url("https://api.openai.com/v1")
    with pytest.raises(ValueError):
        validate_loopback_url("http://192.168.1.20:11434")


def test_localhost_hardening_blocks_rebinding_csrf_and_unauth(tmp_path: Path):
    with _make_client(tmp_path) as client:
        # 1. Missing bearer token -> 401
        r_unauth = client.get("/api/status", headers={"Host": TEST_HOST})
        assert r_unauth.status_code == 401

        # 2. Wrong bearer token -> 401
        r_wrong = client.get(
            "/api/status",
            headers={"Host": TEST_HOST, "Authorization": "Bearer wrong-token"},
        )
        assert r_wrong.status_code == 401

        # 3. DNS rebinding / invalid Host header -> 403
        r_host = client.get(
            "/api/status",
            headers={"Host": "evil.attacker.com:8765", "Authorization": f"Bearer {TEST_TOKEN}"},
        )
        assert r_host.status_code == 403

        # 4. Malicious browser tab cross-origin Origin header -> 403
        r_origin = client.get(
            "/api/status",
            headers={
                "Host": TEST_HOST,
                "Origin": "https://evil-tab.example",
                "Authorization": f"Bearer {TEST_TOKEN}",
            },
        )
        assert r_origin.status_code == 403

        # 5. Cross-site Sec-Fetch-Site -> 403
        r_fetch = client.get(
            "/api/status",
            headers={
                "Host": TEST_HOST,
                "Sec-Fetch-Site": "cross-site",
                "Authorization": f"Bearer {TEST_TOKEN}",
            },
        )
        assert r_fetch.status_code == 403

        # 6. Valid loopback request -> 200 + strict security headers, zero CORS header
        r_ok = client.get("/api/status", headers=_auth_headers())
        assert r_ok.status_code == 200
        assert "default-src 'self'" in r_ok.headers["content-security-policy"]
        assert r_ok.headers["x-frame-options"] == "DENY"
        assert "access-control-allow-origin" not in r_ok.headers


def test_end_to_end_ingest_dashboard_reports_and_ollama_guard(tmp_path: Path):
    with _make_client(tmp_path) as client:
        headers = _auth_headers()

        # Ingest a deep-inspected observation via authenticated loopback IPC
        r_ing = client.post(
            "/api/internal/ingest",
            headers=headers,
            json={
                "observations": [
                    {
                        "exe_path": r"c:\users\dev\app\discord.exe",
                        "exe_name": "discord.exe",
                        "domain": "telemetry.discord.example",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "deep",
                        "bytes_out": 1_450_000,
                        "bytes_in": 240_000,
                        "conn_increment": 12,
                        "category": "Telemetry/Analytics",
                        "schema_keys": ["os_version", "device_id", "installed_apps"],
                        "sensitive_tags": ["machine_hardware_id"],
                        "sensitive_samples": [
                            {"tag": "machine_hardware_id", "preview": "Field 'device_id' sent", "location": "schema_key"}
                        ],
                        "endpoint_label": "POST /api/v9/science",
                    }
                ]
            },
        )
        assert r_ing.status_code == 200
        assert r_ing.json()["accepted"] == 1

        # Overview
        ov = client.get("/api/overview?hours=24", headers=headers).json()
        assert ov["totals"]["active_apps"] == 1
        assert ov["totals"]["unique_domains"] == 1
        assert ov["totals"]["bytes_out"] == 1_450_000
        assert "Telemetry/Analytics" in ov["categories"]

        # App & Domain drilldowns
        apps = client.get("/api/apps?hours=24", headers=headers).json()["apps"]
        app_id = apps[0]["id"]
        app_det = client.get(f"/api/apps/{app_id}?hours=24", headers=headers).json()
        assert "device_id" in app_det["domains"][0]["schema_keys"]

        doms = client.get("/api/domains?hours=24", headers=headers).json()["domains"]
        dom_det = client.get(f"/api/domains/{doms[0]['id']}?hours=24", headers=headers).json()
        assert dom_det["apps"][0]["exe_name"] == "discord.exe"
        assert "deep" in dom_det["summary"]["inspection_modes"]

        # Export Markdown & JSON reports locally
        exp_md = client.post(
            "/api/reports/export",
            headers=headers,
            json={"format": "markdown", "hours": 24, "save_to_disk": True},
        )
        assert exp_md.status_code == 200
        md_data = exp_md.json()
        assert "discord.exe" in md_data["content"]
        assert Path(md_data["saved_path"]).exists()

        # Preview endpoint exposes only aggregated context (no raw secrets)
        r_prev = client.get("/api/ai/preview?hours=24", headers=headers)
        assert r_prev.status_code == 200
        prev_ctx = r_prev.json()["context"]
        assert prev_ctx["totals"]["active_apps"] == 1
        assert prev_ctx["apps"][0]["exe_name"] == "discord.exe"

        # Local AI discovery blocks non-loopback URLs
        r_ai_bad = client.get("/api/ai/models?url=https://api.openai.com", headers=headers)
        assert r_ai_bad.status_code == 400

        # Ollama is OFF by default -> 403
        r_ol_off = client.post("/api/reports/ollama-briefing", headers=headers, json={"hours": 24})
        assert r_ol_off.status_code == 403

        # Reject non-loopback Ollama URL in settings
        r_bad_url = client.post(
            "/api/settings",
            headers=headers,
            json={"ollama_enabled": True, "ollama_url": "https://cloud-llm.example"},
        )
        assert r_bad_url.status_code == 400

        # Enable local Ollama and verify mocked briefing succeeds
        r_en = client.post(
            "/api/settings",
            headers=headers,
            json={"ollama_enabled": True, "ollama_url": "http://127.0.0.1:11434", "ollama_model": "llama3.2"},
        )
        assert r_en.status_code == 200
        with patch(
            "netmanager.api.routes_controls.generate_local_ollama_briefing",
            return_value={"ok": True, "model": "llama3.2", "briefing": "Local summary OK.", "error": ""},
        ):
            r_ol_on = client.post("/api/reports/ollama-briefing", headers=headers, json={"hours": 24})
            assert r_ol_on.status_code == 200
            assert r_ol_on.json()["briefing"] == "Local summary OK."

        # Bypass list validates bad regex
        r_bad_re = client.post("/api/deep/bypass", headers=headers, json={"patterns": ["[unclosed"]})
        assert r_bad_re.status_code == 400

        # Purge requires explicit confirm=True
        assert client.post("/api/purge", headers=headers, json={"confirm": False}).status_code == 400
        assert client.post("/api/purge", headers=headers, json={"confirm": True}).status_code == 200
        assert client.get("/api/apps?hours=24", headers=headers).json()["apps"] == []


def test_browser_exclusion_separate_tab_and_purge(tmp_path: Path):
    with _make_client(tmp_path) as client:
        headers = _auth_headers()

        # 1. By default, log_browsers is False -> brave.exe is ignored completely
        r_ing1 = client.post(
            "/api/internal/ingest",
            headers=headers,
            json={
                "observations": [
                    {
                        "exe_path": r"c:\program files\bravesoftware\brave-browser\application\brave.exe",
                        "exe_name": "brave.exe",
                        "domain": "random-news-site.example",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "passive",
                        "bytes_out": 500_000,
                        "conn_increment": 5,
                    },
                    {
                        "exe_path": r"c:\users\dev\app\spotify.exe",
                        "exe_name": "spotify.exe",
                        "domain": "apresolve.spotify.com",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "passive",
                        "bytes_out": 42_000,
                        "conn_increment": 2,
                    },
                ]
            },
        )
        assert r_ing1.status_code == 200
        assert len(client.get("/api/apps?hours=24&scope=apps", headers=headers).json()["apps"]) == 1
        assert client.get("/api/apps?hours=24&scope=browsers", headers=headers).json()["apps"] == []

        # 2. Turn log_browsers ON -> brave.exe appears ONLY in scope=browsers, never in Summary/Apps/Domains/Alerts
        assert client.post("/api/settings", headers=headers, json={"log_browsers": True}).status_code == 200
        client.post(
            "/api/internal/ingest",
            headers=headers,
            json={
                "observations": [
                    {
                        "exe_path": r"c:\program files\bravesoftware\brave-browser\application\brave.exe",
                        "exe_name": "brave.exe",
                        "domain": "random-news-site.example",
                        "dest_port": 443,
                        "protocol": "TCP",
                        "inspection_mode": "passive",
                        "bytes_out": 900_000,
                        "conn_increment": 10,
                    }
                ]
            },
        )
        ov_apps = client.get("/api/overview?hours=24", headers=headers).json()
        assert ov_apps["totals"]["active_apps"] == 1
        assert ov_apps["totals"]["bytes_out"] == 42_000
        assert [d["domain"] for d in client.get("/api/domains?hours=24", headers=headers).json()["domains"]] == [
            "apresolve.spotify.com"
        ]
        browsers = client.get("/api/apps?hours=24&scope=browsers", headers=headers).json()["apps"]
        assert len(browsers) == 1
        assert browsers[0]["exe_name"] == "brave.exe"

        # 3. Purge browser logs removes brave.exe + its exclusive domains, keeps spotify.exe intact
        r_purge = client.post("/api/browsers/purge", headers=headers)
        assert r_purge.status_code == 200
        assert r_purge.json()["apps_deleted"] == 1
        assert client.get("/api/apps?hours=24&scope=browsers", headers=headers).json()["apps"] == []
        assert len(client.get("/api/apps?hours=24&scope=apps", headers=headers).json()["apps"]) == 1


def test_frontend_has_zero_external_cdn_links():
    import re

    url_re = re.compile(r"https?://[^\s\"'<>`]+", re.IGNORECASE)
    allowed = {
        "http://www.w3.org/2000/svg",
        "http://127.0.0.1:11434",
        "http://127.0.0.1:1234",
        "http://127.0.0.1:8080",
    }
    static_root = Path(__file__).resolve().parent.parent / "netmanager" / "static"
    for f in static_root.rglob("*"):
        if f.is_file():
            content = f.read_text(encoding="utf-8", errors="ignore")
            for match in url_re.findall(content):
                assert match in allowed, f"Unexpected external URL {match!r} found in {f}"
