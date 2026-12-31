"""Strictly optional, off-by-default Local AI briefing module (Ollama + local OpenAI-compatible servers).

Privacy invariants:
- Disabled by default (`ollama_enabled == False`).
- Endpoint URL is strictly validated to loopback (`127.0.0.1` / `localhost`).
- Sends ONLY aggregated metadata, domain counts, payload categories, observed key names,
  and sensitive-tag counts — NEVER raw payloads, bodies, or unmasked secrets.
- Supports local Ollama (127.0.0.1:11434) AND local OpenAI-compatible GGUF runners
  (LM Studio 127.0.0.1:1234, llama-server 127.0.0.1:8080) with live model auto-discovery.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from netmanager.config import DEFAULT_OLLAMA_MODEL, DEFAULT_OLLAMA_URL, validate_loopback_url

_NON_TEXT_MODEL_HINTS = ("image", "embed", "whisper", "tts", "flux", "sdxl", "llava-vision-only")


def _score_model_for_briefing(name: str, size_bytes: int) -> int:
    """Prefer fast, capable text-reasoning models (e.g., Qwen3.5/3.6, Gemma, Llama) and skip image/embed models."""
    low = (name or "").lower()
    if any(tok in low for tok in _NON_TEXT_MODEL_HINTS):
        return -100
    score = 10
    if "qwen3.6" in low or "qwen3.5" in low:
        score += 35
    elif "qwen2.5" in low or "gemma-4" in low or "gemma4" in low or "llama3" in low:
        score += 25
    # Sweet spot: 4B - 14B (~2.5 GB - 10 GB) is fast & accurate on consumer hardware
    gb = size_bytes / (1024**3) if size_bytes > 0 else 0
    if 3.5 <= gb <= 10.0:
        score += 20
    elif 1.5 <= gb < 3.5:
        score += 12
    elif gb > 10.0:
        score += 15
    return score


def discover_local_ai_models(
    endpoint_url: str = DEFAULT_OLLAMA_URL, timeout_seconds: float = 3.0
) -> dict[str, Any]:
    """Probe a strictly loopback local LLM server (Ollama or LM Studio / llama-server) for installed models."""
    safe_url = validate_loopback_url(endpoint_url)
    with httpx.Client(timeout=timeout_seconds, trust_env=False) as client:
        # 1. Try native Ollama /api/tags
        try:
            r = client.get(f"{safe_url}/api/tags")
            if r.status_code == 200:
                payload = r.json()
                raw_models = payload.get("models") or []
                models: list[dict[str, Any]] = []
                for m in raw_models:
                    name = str(m.get("name") or m.get("model") or "").strip()
                    if not name:
                        continue
                    size_b = int(m.get("size") or 0)
                    details = m.get("details") or {}
                    caps = m.get("capabilities") or []
                    models.append(
                        {
                            "name": name,
                            "size_gb": round(size_b / (1024**3), 1) if size_b else None,
                            "parameter_size": str(details.get("parameter_size") or ""),
                            "quantization": str(details.get("quantization_level") or ""),
                            "supports_thinking": "thinking" in caps,
                            "score": _score_model_for_briefing(name, size_b),
                        }
                    )
                models.sort(key=lambda x: x["score"], reverse=True)
                usable = [m for m in models if m["score"] > 0]
                rec = usable[0]["name"] if usable else (models[0]["name"] if models else "")
                for m in models:
                    m["recommended"] = bool(rec and m["name"] == rec)
                return {
                    "online": True,
                    "backend": "ollama",
                    "url": safe_url,
                    "models": models,
                    "recommended_model": rec,
                    "error": "",
                }
        except httpx.ConnectError:
            return {
                "online": False,
                "backend": "unknown",
                "url": safe_url,
                "models": [],
                "recommended_model": "",
                "error": f"No local AI server responding at {safe_url}. Start Ollama, LM Studio, or llama-server locally.",
            }
        except Exception:
            pass

        # 2. Fallback: OpenAI-compatible local runner (/v1/models — LM Studio, llama-server, Ollama /v1)
        try:
            r2 = client.get(f"{safe_url}/v1/models")
            if r2.status_code == 200:
                payload = r2.json()
                raw_data = payload.get("data") or []
                models = []
                for m in raw_data:
                    mid = str(m.get("id") or "").strip()
                    if not mid:
                        continue
                    models.append(
                        {
                            "name": mid,
                            "size_gb": None,
                            "parameter_size": "",
                            "quantization": "",
                            "supports_thinking": False,
                            "score": _score_model_for_briefing(mid, 0),
                        }
                    )
                models.sort(key=lambda x: x["score"], reverse=True)
                usable = [m for m in models if m["score"] > 0]
                rec = usable[0]["name"] if usable else (models[0]["name"] if models else "")
                for m in models:
                    m["recommended"] = bool(rec and m["name"] == rec)
                return {
                    "online": True,
                    "backend": "openai_local",
                    "url": safe_url,
                    "models": models,
                    "recommended_model": rec,
                    "error": "",
                }
        except Exception as exc:
            return {
                "online": False,
                "backend": "unknown",
                "url": safe_url,
                "models": [],
                "recommended_model": "",
                "error": f"Could not query models at {safe_url}: {exc}",
            }

    return {
        "online": False,
        "backend": "unknown",
        "url": safe_url,
        "models": [],
        "recommended_model": "",
        "error": f"Server at {safe_url} did not expose /api/tags or /v1/models.",
    }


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


def _build_prompt(context: dict[str, Any]) -> str:
    return (
        "You are a calm, concise Windows privacy engineer explaining a PC owner's outbound internet "
        "activity in plain English based ONLY on the aggregated summary JSON below. "
        "Never invent apps, domains, or risks not present in the JSON. Avoid jargon. "
        "Answer in 3 short sections:\n"
        "1. Bottom line (2 plain-English sentences: is everything normal, or does something stand out?)\n"
        "2. Top apps & what they sent (3–5 short bullets: app name, domain count, data volume, plain-English type, any sensitive tags or field names)\n"
        "3. Suggested next steps (1–3 concrete actions, or say 'Nothing urgent right now')\n\n"
        f"AGGREGATED_ROLLUPS_JSON:\n{json.dumps(context, indent=2)}\n"
    )


def generate_local_ollama_briefing(
    digest: dict[str, Any],
    *,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    model: str = DEFAULT_OLLAMA_MODEL,
    timeout_seconds: float = 90.0,
) -> dict[str, Any]:
    """Query strictly local Ollama or OpenAI-compatible GGUF server (127.0.0.1) for a plain-English briefing."""
    safe_url = validate_loopback_url(ollama_url)
    context = build_safe_llm_context(digest)
    prompt = _build_prompt(context)

    discovery = discover_local_ai_models(safe_url, timeout_seconds=3.0)
    backend = discovery.get("backend", "ollama")

    # Auto-fallback to first recommended installed model if configured model isn't present
    installed_names = {m["name"] for m in discovery.get("models") or []}
    chosen_model = (model or "").strip()
    if installed_names and chosen_model not in installed_names:
        chosen_model = discovery.get("recommended_model") or next(iter(installed_names))

    try:
        with httpx.Client(timeout=timeout_seconds, trust_env=False) as client:
            if backend == "openai_local":
                resp = client.post(
                    f"{safe_url}/v1/chat/completions",
                    json={
                        "model": chosen_model,
                        "messages": [{"role": "user", "content": prompt}],
                        "temperature": 0.2,
                        "stream": False,
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                text = (
                    ((data.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
                ).strip()
            else:
                # Native Ollama /api/generate — disable verbose thinking tokens for fast briefings
                body: dict[str, Any] = {
                    "model": chosen_model,
                    "prompt": prompt,
                    "stream": False,
                    "think": False,
                    "options": {"temperature": 0.2},
                }
                resp = client.post(f"{safe_url}/api/generate", json=body)
                if resp.status_code == 400:
                    # Compatibility fallback for older Ollama versions without `think` field
                    body.pop("think", None)
                    resp = client.post(f"{safe_url}/api/generate", json=body)
                resp.raise_for_status()
                data = resp.json()
                text = (data.get("response") or "").strip()

            if not text:
                return {"ok": False, "error": "Local AI returned an empty response.", "briefing": ""}
            return {
                "ok": True,
                "model": chosen_model,
                "backend": backend,
                "briefing": text,
                "error": "",
            }
    except httpx.ConnectError:
        return {
            "ok": False,
            "error": f"Could not connect to local AI at {safe_url}. Make sure Ollama, LM Studio, or llama-server is running.",
            "briefing": "",
        }
    except httpx.HTTPStatusError as exc:
        return {
            "ok": False,
            "error": f"Local AI returned HTTP {exc.response.status_code}: {exc.response.text[:220]}",
            "briefing": "",
        }
    except Exception as exc:
        return {"ok": False, "error": f"Local AI briefing failed: {exc}", "briefing": ""}
