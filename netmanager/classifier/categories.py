"""Deterministic plain-English payload classifier.

Produces one of the 8 core plain-English categories:
- Telemetry/Analytics
- API JSON
- Form Data
- File/Binary Upload
- Media/Streaming
- Auth/Session
- Crash Report
- Encrypted (Opaque/Uninspected)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from netmanager.classifier.schema_extractor import extract_schema_keys
from netmanager.classifier.sensitive_detector import SensitiveDetector, SensitiveFinding

CAT_TELEMETRY = "Telemetry/Analytics"
CAT_API_JSON = "API JSON"
CAT_FORM_DATA = "Form Data"
CAT_BINARY_UPLOAD = "File/Binary Upload"
CAT_MEDIA = "Media/Streaming"
CAT_AUTH = "Auth/Session"
CAT_CRASH = "Crash Report"
CAT_ENCRYPTED = "Encrypted (Opaque/Uninspected)"

_TELEMETRY_DOMAIN_HINTS = (
    "telemetry",
    "metrics",
    "analytics",
    "events.data.",
    "vortex.data.",
    "watson.",
    "pipe.aria.",
    "segment.io",
    "segment.com",
    "mixpanel",
    "amplitude",
    "google-analytics",
    "doubleclick",
    "datadoghq",
    "newrelic",
    "posthog",
    "stats.",
    "beacon.",
    "logging.",
)

_CRASH_HINTS = (
    "sentry",
    "crashlytics",
    "bugsnag",
    "raygun",
    "backtrace",
    "crash",
    "minidump",
    "exception",
    "stacktrace",
    "error-report",
)

_AUTH_PATH_HINTS = (
    "/oauth",
    "/login",
    "/signin",
    "/auth",
    "/token",
    "/session",
    "/sso",
    "/saml",
    "/oidc",
    "/refresh",
)

_TELEMETRY_PATH_HINTS = (
    "/telemetry",
    "/metrics",
    "/analytics",
    "/collect",
    "/track",
    "/beacon",
    "/events",
    "/v1/t",
    "/v1/p",
    "/log",
    "/ping",
)

_TELEMETRY_KEY_HINTS = {
    "telemetry",
    "event_name",
    "session_duration",
    "os_version",
    "installed_apps",
    "device_id",
    "machine_id",
    "anonymous_id",
    "metrics",
    "app_version",
    "cpu_cores",
    "screen_resolution",
}

_CRASH_KEY_HINTS = {
    "stacktrace",
    "exception",
    "crash_id",
    "minidump",
    "breadcrumbs",
    "error_message",
    "traceback",
}

_AUTH_KEY_HINTS = {
    "password",
    "grant_type",
    "client_secret",
    "refresh_token",
    "access_token",
    "id_token",
    "mfa_code",
    "otp",
}

_MEDIA_DOMAIN_HINTS = (
    "googlevideo.com",
    "nflxvideo.net",
    "twitchcdn",
    "ttvnw.net",
    "spotifycdn",
    "scdn.co",
    "akamaized.net",
    "vimeo",
    "soundcloud",
)


@dataclass
class PayloadClassification:
    category: str
    schema_keys: list[str] = field(default_factory=list)
    sensitive_findings: list[SensitiveFinding] = field(default_factory=list)
    endpoint_label: str = ""


def classify_passive_connection(
    *, domain: str, dest_port: int, protocol: str, is_plaintext: bool = False
) -> str:
    """Classify an uninspected/passive connection using domain & transport metadata."""
    dom = (domain or "").lower()
    if any(h in dom for h in _CRASH_HINTS):
        return CAT_CRASH
    if any(h in dom for h in _TELEMETRY_DOMAIN_HINTS):
        return CAT_TELEMETRY
    if any(h in dom for h in _MEDIA_DOMAIN_HINTS):
        return CAT_MEDIA
    if not is_plaintext and (dest_port in (443, 8443, 993, 995, 465, 853) or protocol == "QUIC"):
        return CAT_ENCRYPTED
    return CAT_ENCRYPTED


def classify_payload(
    *,
    domain: str,
    method: str,
    path: str,
    headers: dict[str, str],
    body: bytes,
    query_string: str = "",
    detector: SensitiveDetector | None = None,
) -> PayloadClassification:
    """Inspect a decrypted or plaintext HTTP request in memory and classify it cleanly."""
    dom = (domain or "").lower()
    path_clean = (path or "/").split("?", 1)[0][:180]
    path_lower = path_clean.lower()
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    ct = hdrs.get("content-type", "").lower()

    schema_keys = extract_schema_keys(ct, body, query_string=query_string)
    key_leaves = {k.rsplit(".", 1)[-1].lower() for k in schema_keys}

    det = detector or SensitiveDetector()
    findings = det.scan(
        headers=hdrs,
        body=body,
        schema_keys=schema_keys,
        url_path=f"{path_clean}?{query_string}" if query_string else path_clean,
    )

    category = _determine_category(
        dom=dom,
        path_lower=path_lower,
        content_type=ct,
        body_len=len(body),
        key_leaves=key_leaves,
        method=method.upper(),
    )

    endpoint_label = f"{method.upper()} {path_clean}" if method else path_clean
    return PayloadClassification(
        category=category,
        schema_keys=schema_keys,
        sensitive_findings=findings,
        endpoint_label=endpoint_label,
    )


def _determine_category(
    *,
    dom: str,
    path_lower: str,
    content_type: str,
    body_len: int,
    key_leaves: set[str],
    method: str,
) -> str:
    # 1. Crash reports (high specificity)
    if (
        any(h in dom for h in _CRASH_HINTS)
        or any(h in path_lower for h in ("/crash", "/minidump", "/envelope", "/error"))
        or len(key_leaves & _CRASH_KEY_HINTS) >= 1
    ):
        return CAT_CRASH

    # 2. Auth / Session
    if (
        any(h in path_lower for h in _AUTH_PATH_HINTS)
        or len(key_leaves & _AUTH_KEY_HINTS) >= 1
    ):
        return CAT_AUTH

    # 3. Telemetry / Analytics
    if (
        any(h in dom for h in _TELEMETRY_DOMAIN_HINTS)
        or any(h in path_lower for h in _TELEMETRY_PATH_HINTS)
        or len(key_leaves & _TELEMETRY_KEY_HINTS) >= 2
    ):
        return CAT_TELEMETRY

    # 4. Media / Streaming
    if (
        any(content_type.startswith(p) for p in ("video/", "audio/", "image/"))
        or any(h in dom for h in _MEDIA_DOMAIN_HINTS)
        or any(ext in path_lower for ext in (".m3u8", ".mpd", ".ts", ".mp4", ".webm", ".ogg"))
    ):
        return CAT_MEDIA

    # 5. File / Binary Upload
    if (
        "application/octet-stream" in content_type
        or "application/zip" in content_type
        or "application/gzip" in content_type
        or "application/pdf" in content_type
        or ("multipart/form-data" in content_type and body_len > 64 * 1024)
        or (method in ("PUT", "POST") and "/upload" in path_lower)
    ):
        return CAT_BINARY_UPLOAD

    # 6. Form Data
    if "application/x-www-form-urlencoded" in content_type or "multipart/form-data" in content_type:
        return CAT_FORM_DATA

    # 7. API JSON
    if "json" in content_type or (key_leaves and method in ("POST", "PUT", "PATCH", "GET")):
        return CAT_API_JSON

    # Default for inspected HTTP with no structured body
    return CAT_API_JSON
