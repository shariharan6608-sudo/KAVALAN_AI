"""Optional live LLM adapter (Gemini REST API via stdlib urllib).

KAVALAN-AI runs 100% locally with zero API keys required. If GEMINI_API_KEY is
configured in the environment, the platform augments investigator copilot answers
and executive summaries using live Gemini inference while preserving all local
forensic determinism and zero external dependencies.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any


def llm_status() -> dict[str, Any]:
    key = os.environ.get("GEMINI_API_KEY", "").strip()
    model = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash").strip()
    return {
        "mode": "hybrid-gemini" if key else "local-deterministic-agents",
        "gemini_configured": bool(key),
        "model": model if key else "KAVALAN-Rule+Graph-Engine-v1",
    }


def generate_optional_llm(prompt: str, system_instruction: str = "", timeout: int = 12) -> str | None:
    """Call Gemini REST API if GEMINI_API_KEY is set; return None on absence or error."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None
    model = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash").strip()
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    payload: dict[str, Any] = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.25, "maxOutputTokens": 700},
    }
    if system_instruction:
        payload["systemInstruction"] = {"parts": [{"text": system_instruction}]}

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            candidates = data.get("candidates") or []
            if candidates:
                parts = candidates[0].get("content", {}).get("parts", [])
                text = "".join(p.get("text", "") for p in parts).strip()
                return text or None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError):
        return None
    return None
