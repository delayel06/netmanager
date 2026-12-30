"""Strictly optional, off-by-default Local Ollama briefing module.

Privacy invariants:
- Disabled by default (`ollama_enabled == False`).
- Endpoint URL is strictly validated to loopback (`127.0.0.1` / `localhost`).
- Sends ONLY aggregated metadata, domain counts, payload categories, observed key names,
  and sensitive-tag counts — NEVER raw payloads, bodies, or unmasked secrets.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from netmanager.config import DEFAULT_OLLAMA_MODEL, DEFAULT_OLLAMA_URL, validate_loopback_url


def build_safe_llm_context(digest: dict[str, Any]) -> dict[str, Any]:
    """Strip everything down to compact aggregated metadata + field key names only."""
    return {
        "window": digest["window"],
        "totals": digest["totals"],
        "categories": digest["categories"],
        "sensitive_tags": digest["sensitive_tags"],
        "attention_needed": [
            {"severity": a["severity"], "type": a["type"], "title": a["title"]}
            for a in digest["attention_needed"][:12]
        ],
        "apps": [
            {
                "exe_name": a["exe_name"],
                "bytes_out": a["bytes_out"],
                "unique_domains": a["unique_domains"],
                "top_domains": a["top_domains"][:5],
                "categories": a["categories"],
                "sensitive_tags": a["sensitive_tags"],
                "observed_schema_keys": a["observed_schema_keys"][:15],
            }
            for a in digest["app_summaries"][:10]
        ],
    }


def generate_local_ollama_briefing(
    digest: dict[str, Any],
    *,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    model: str = DEFAULT_OLLAMA_MODEL,
    timeout_seconds: float = 45.0,
) -> dict[str, Any]:
    """Query strictly local Ollama (127.0.0.1:11434) to write a concise plain-English briefing."""
    safe_url = validate_loopback_url(ollama_url)
    context = build_safe_llm_context(digest)
    prompt = (
        "You are a Windows privacy and security analyst writing a concise, plain-English briefing "
        "for a PC owner based ONLY on the aggregated outbound traffic rollups below. "
        "Do not invent domains, apps, or data not present in the JSON. "
        "Structure your reply in 3 short sections:\n"
        "1. Overall Summary (2 sentences)\n"
        "2. Notable App Activity (3-5 crisp bullets naming app, domain count, volume, categories, and any sensitive tags or notable JSON field names)\n"
        "3. Recommended Hygiene Actions (1-3 bullets)\n\n"
        f"AGGREGATED_ROLLUPS_JSON:\n{json.dumps(context, indent=2)}\n"
    )

    try:
        with httpx.Client(timeout=timeout_seconds, trust_env=False) as client:
            resp = client.post(
                f"{safe_url}/api/generate",
                json={
                    "model": model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {"temperature": 0.2},
                },
            )
            resp.raise_for_status()
            data = resp.json()
            text = (data.get("response") or "").strip()
            if not text:
                return {"ok": False, "error": "Ollama returned an empty response.", "briefing": ""}
            return {"ok": True, "model": model, "briefing": text, "error": ""}
    except httpx.ConnectError:
        return {
            "ok": False,
            "error": f"Could not connect to local Ollama at {safe_url}. Start Ollama locally and ensure model '{model}' is pulled.",
            "briefing": "",
        }
    except httpx.HTTPStatusError as exc:
        return {
            "ok": False,
            "error": f"Local Ollama returned HTTP {exc.response.status_code}: {exc.response.text[:200]}",
            "briefing": "",
        }
    except Exception as exc:
        return {"ok": False, "error": f"Local Ollama briefing failed: {exc}", "briefing": ""}
