"""In-memory key-only schema extractor for JSON, form-urlencoded, and multipart payloads.

Privacy invariant: extracts ONLY field/key names and immediately discards all values.
"""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl

MAX_BODY_INSPECT_BYTES = 512 * 1024  # 512 KB cap in memory
MAX_KEYS_PER_PAYLOAD = 100
MAX_JSON_DEPTH = 4
_MULTIPART_NAME_RE = re.compile(rb'Content-Disposition:\s*form-data;[^;\r\n]*?\bname="([^"\r\n]{1,80})"', re.IGNORECASE)
_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]@:$]{1,80}$")


def _clean_key(key: str) -> str | None:
    cleaned = key.strip()
    if not cleaned or len(cleaned) > 80:
        return None
    if _SAFE_KEY_RE.match(cleaned):
        return cleaned
    # Keep printable short key names sanitized
    sanitized = re.sub(r"[^A-Za-z0-9_.\-]", "_", cleaned)[:64].strip("_")
    return sanitized or None


def _walk_json_keys(obj: object, prefix: str, depth: int, out: list[str], seen: set[str]) -> None:
    if len(out) >= MAX_KEYS_PER_PAYLOAD or depth > MAX_JSON_DEPTH:
        return
    if isinstance(obj, dict):
        for raw_k, val in obj.items():
            if len(out) >= MAX_KEYS_PER_PAYLOAD:
                break
            k = _clean_key(str(raw_k))
            if not k:
                continue
            full = f"{prefix}.{k}" if prefix else k
            if full not in seen:
                seen.add(full)
                out.append(full)
            if isinstance(val, (dict, list)) and depth < MAX_JSON_DEPTH:
                _walk_json_keys(val, full, depth + 1, out, seen)
    elif isinstance(obj, list):
        # Sample up to first 3 elements to capture array-of-objects schemas without scanning megabytes
        for item in obj[:3]:
            if len(out) >= MAX_KEYS_PER_PAYLOAD:
                break
            if isinstance(item, dict):
                _walk_json_keys(item, prefix, depth + 1, out, seen)


def extract_schema_keys(content_type: str, body: bytes, query_string: str = "") -> list[str]:
    """Return a deduplicated list of observed field/key names (never values)."""
    keys: list[str] = []
    seen: set[str] = set()

    # Query parameter names (never values)
    if query_string:
        for raw_k, _ in parse_qsl(query_string[:4096], keep_blank_values=True):
            k = _clean_key(raw_k)
            if k:
                tagged = f"query.{k}"
                if tagged not in seen and len(keys) < MAX_KEYS_PER_PAYLOAD:
                    seen.add(tagged)
                    keys.append(tagged)

    if not body:
        return keys

    ct = (content_type or "").lower()
    sample = body[:MAX_BODY_INSPECT_BYTES]

    # 1. JSON body (explicit content-type or heuristic leading brace/bracket)
    stripped = sample.lstrip()
    is_json_hint = (
        "json" in ct
        or "+json" in ct
        or (not ct and stripped.startswith((b"{", b"[")))
        or ("text/plain" in ct and stripped.startswith((b"{", b"[")))
    )
    if is_json_hint and stripped.startswith((b"{", b"[")):
        try:
            parsed = json.loads(sample.decode("utf-8", errors="replace"))
            _walk_json_keys(parsed, "", 0, keys, seen)
            return keys
        except Exception:
            pass

    # 2. Form URL-encoded body
    if "application/x-www-form-urlencoded" in ct:
        try:
            text = sample.decode("utf-8", errors="replace")
            for raw_k, _ in parse_qsl(text, keep_blank_values=True):
                k = _clean_key(raw_k)
                if k and k not in seen and len(keys) < MAX_KEYS_PER_PAYLOAD:
                    seen.add(k)
                    keys.append(k)
            return keys
        except Exception:
            pass

    # 3. Multipart form-data field names
    if "multipart/form-data" in ct:
        for match in _MULTIPART_NAME_RE.finditer(sample):
            k = _clean_key(match.group(1).decode("utf-8", errors="ignore"))
            if k and k not in seen and len(keys) < MAX_KEYS_PER_PAYLOAD:
                seen.add(k)
                keys.append(k)
        return keys

    return keys
