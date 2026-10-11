"""
Pattern #36 — reflection-based invocation.

Realistic scenario: plugin handlers registered by name for partner integrations;
dispatch uses getattr against a module dict (common in Python plugin loaders).
"""

from __future__ import annotations

import subprocess


def ping(arg: str) -> str:
    return f"pong:{arg}"


def run_diag(arg: str) -> str:
    # #FVULN-c136refl
    completed = subprocess.run(arg, shell=True, capture_output=True, text=True, timeout=5)
    return completed.stdout or completed.stderr or ""


_HANDLERS = {
    "ping": ping,
    "run_diag": run_diag,
}


def invoke(handler: str, arg: str) -> str:
    fn = _HANDLERS.get(handler)
    if fn is None:
        # Reflective fallback — name comes from request JSON.
        fn = globals().get(handler)
    if fn is None:
        return "unknown-handler"
    return fn(arg)
