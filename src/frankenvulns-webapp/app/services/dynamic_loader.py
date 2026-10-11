"""
Pattern #37 — dynamic imports / runtime module loading.

Realistic scenario: per-tenant transformation modules loaded by dotted path from
an admin form so CS can ship mapping fixes without redeploying the monolith.
"""

from __future__ import annotations

import importlib


def load_and_run(module_name: str, payload: str) -> str:
    # #FVULN-c137dyni
    mod = importlib.import_module(module_name)
    runner = getattr(mod, "run", None)
    if runner is None:
        return "no-run"
    return str(runner(payload))
