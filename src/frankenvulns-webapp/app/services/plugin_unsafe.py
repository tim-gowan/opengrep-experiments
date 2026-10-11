"""Unsafe dynamically loadable plugin — selected when module path is attacker-controlled."""

from __future__ import annotations

import subprocess


def run(payload: str) -> str:
    # Local command sink. Only reached when dynamic_loader selects this module.
    # #FVULN-c137sink
    subprocess.run(payload, shell=True, check=False, timeout=5)
    return "executed"
