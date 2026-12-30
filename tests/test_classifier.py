"""Tests for payload categorizer, key-only schema extractor, and masked sensitive detector."""

from __future__ import annotations

import json

from netmanager.classifier.categories import (
    CAT_API_JSON,
    CAT_AUTH,
    CAT_BINARY_UPLOAD,
    CAT_CRASH,
    CAT_ENCRYPTED,
    CAT_FORM_DATA,
    CAT_MEDIA,
    CAT_TELEMETRY,
    classify_passive_connection,
    classify_payload,
)
from netmanager.classifier.schema_extractor import extract_schema_keys
from netmanager.classifier.sensitive_detector import SensitiveDetector


def test_schema_extractor_keeps_keys_only_and_drops_values():
    body = json.dumps(
        {
            "os_version": "Windows 11 24H2",
            "device_id": "SECRET-HWID-9999",
            "user": {"username": "LilianSecret", "email": "alice@private.org"},
            "installed_apps": [{"name": "SecretApp", "ver": "1.0"}],
        }
    ).encode("utf-8")
    keys = extract_schema_keys("application/json", body, query_string="session=rawval&mode=fast")
    assert "os_version" in keys
    assert "device_id" in keys
    assert "user.username" in keys
    assert "user.email" in keys
    assert "installed_apps.name" in keys
    assert "query.session" in keys
    # Crucial privacy check: zero values leaked into extracted keys
    joined = " ".join(keys)
    assert "SECRET-HWID-9999" not in joined
    assert "LilianSecret" not in joined
    assert "alice@private.org" not in joined
    assert "rawval" not in joined


def test_schema_extractor_form_and_multipart():
    form_keys = extract_schema_keys(
        "application/x-www-form-urlencoded", b"username=bob&password=hunter2&remember=1"
    )
    assert form_keys == ["username", "password", "remember"]

    mp_body = (
        b"--bound\r\n"
        b'Content-Disposition: form-data; name="report_type"\r\n\r\ncrash\r\n'
        b"--bound\r\n"
        b'Content-Disposition: form-data; name="dump_file"; filename="c.dmp"\r\n\r\nBIN\r\n'
        b"--bound--\r\n"
    )
    mp_keys = extract_schema_keys("multipart/form-data; boundary=bound", mp_body)
    assert mp_keys == ["report_type", "dump_file"]


def test_sensitive_detector_flags_and_masks_values():
    det = SensitiveDetector(
        local_username="Lilian",
        local_hostname="DESKTOP-LILIAN99",
        machine_guid="11223344-5566-7788-99aa-bbccddeeff00",
        local_macs={"aa:bb:cc:dd:ee:ff"},
    )
    raw_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    raw_api_key = "sk_" + "test_" + "99887766554433221100aabbccdd"
    body = json.dumps(
        {
            "email": "lilian.test@example.com",
            "path": r"C:\Users\Lilian\Documents\taxes.xlsx",
            "hwid": "11223344-5566-7788-99aa-bbccddeeff00",
            "token": raw_api_key,
        }
    ).encode("utf-8")

    findings = det.scan(
        headers={
            "Authorization": f"Bearer {raw_jwt}",
            "Cookie": "sid=supersecretcookie123; theme=dark",
        },
        body=body,
        schema_keys=["email", "path", "hwid", "token"],
    )
    tags = {f.tag for f in findings}
    assert "jwt_token" in tags
    assert "session_cookie" in tags
    assert "email" in tags
    assert "windows_user_path" in tags
    assert "machine_hardware_id" in tags
    assert "api_key_or_bearer" in tags

    # Verify zero raw secret values leak into masked previews
    all_previews = " ".join(f.masked_preview for f in findings)
    assert "lilian.test@example.com" not in all_previews
    assert raw_jwt not in all_previews
    assert raw_api_key not in all_previews
    assert "supersecretcookie123" not in all_previews
    assert "11223344-5566-7788-99aa-bbccddeeff00" not in all_previews


def test_all_eight_payload_categories():
    det = SensitiveDetector(local_username="Tester", local_hostname="TESTHOST", machine_guid="none", local_macs=set())

    c_tel = classify_payload(
        domain="telemetry.vendor.com",
        method="POST",
        path="/v1/events",
        headers={"content-type": "application/json"},
        body=b'{"os_version":"11","device_id":"abc"}',
        detector=det,
    )
    assert c_tel.category == CAT_TELEMETRY

    c_crash = classify_payload(
        domain="o123.ingest.sentry.io",
        method="POST",
        path="/api/1/envelope/",
        headers={"content-type": "application/json"},
        body=b'{"exception":"NullRef","stacktrace":"..."}',
        detector=det,
    )
    assert c_crash.category == CAT_CRASH

    c_auth = classify_payload(
        domain="auth.service.com",
        method="POST",
        path="/oauth/token",
        headers={"content-type": "application/json"},
        body=b'{"grant_type":"refresh_token","refresh_token":"xyz"}',
        detector=det,
    )
    assert c_auth.category == CAT_AUTH

    c_form = classify_payload(
        domain="app.service.com",
        method="POST",
        path="/profile/update",
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=b"display_name=alice&bio=hello",
        detector=det,
    )
    assert c_form.category == CAT_FORM_DATA

    c_bin = classify_payload(
        domain="storage.service.com",
        method="PUT",
        path="/files/upload",
        headers={"content-type": "application/octet-stream"},
        body=b"\x00\x01\x02\x03",
        detector=det,
    )
    assert c_bin.category == CAT_BINARY_UPLOAD

    c_media = classify_payload(
        domain="cdn.service.com",
        method="POST",
        path="/clip.mp4",
        headers={"content-type": "video/mp4"},
        body=b"\x00\x00\x00\x18ftyp",
        detector=det,
    )
    assert c_media.category == CAT_MEDIA

    c_json = classify_payload(
        domain="api.service.com",
        method="POST",
        path="/v2/items",
        headers={"content-type": "application/json"},
        body=b'{"item":"book","qty":2}',
        detector=det,
    )
    assert c_json.category == CAT_API_JSON

    assert classify_passive_connection(domain="api.github.com", dest_port=443, protocol="TCP") == CAT_ENCRYPTED
