"""HTTP client for the relay sidecar (pattern #48)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request


def forward_hook(hook: str) -> dict:
    url = os.environ.get("RELAY_URL", "http://127.0.0.1:8081").rstrip("/") + "/dispatch"
    payload = json.dumps({"hook": hook}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"error": str(exc)}
