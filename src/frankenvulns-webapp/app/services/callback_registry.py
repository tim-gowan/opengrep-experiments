"""
Pattern #41 — callbacks registered in one place and invoked elsewhere.

Realistic scenario: lifecycle hooks for order state changes; admin UI registers
shell hooks, a worker process fires them asynchronously.
"""

from __future__ import annotations

import subprocess
from typing import Callable

_HOOKS: dict[str, str] = {}


def register(name: str, command: str) -> None:
    _HOOKS[name] = command


def fire(name: str) -> dict:
    command = _HOOKS.get(name)
    if not command:
        return {"error": "missing"}
    # #FVULN-c141cb01
    completed = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=5)
    return {"code": completed.returncode, "stdout": completed.stdout}


def as_callable(name: str) -> Callable[[], dict]:
    return lambda: fire(name)
