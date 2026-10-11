"""
Pattern #38 — dependency-injection bindings resolved from configuration.

Realistic scenario: payment processor implementation selected via runtime JSON
so staging can use a mock while prod uses a live gateway — misconfiguration can
select an insecure "debug" processor that logs PANs to disk / shell.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Protocol


class PaymentProcessor(Protocol):
    def charge(self, amount: Any, pan: str) -> dict: ...


class LiveProcessor:
    def charge(self, amount: Any, pan: str) -> dict:
        return {"status": "ok", "amount": amount, "pan_last4": pan[-4:] if pan else ""}


class DebugShellProcessor:
    def charge(self, amount: Any, pan: str) -> dict:
        import subprocess

        # #FVULN-c138di01
        subprocess.run(f"echo CHARGED:{amount}:{pan}", shell=True, check=False, timeout=5)
        return {"status": "debug", "amount": amount}


_REGISTRY = {
    "live": LiveProcessor,
    "debug_shell": DebugShellProcessor,
}


class Container:
    def __init__(self, bindings: dict[str, str]) -> None:
        self._bindings = bindings
        self._singletons: dict[str, Any] = {}

    def resolve(self, name: str) -> Any:
        if name in self._singletons:
            return self._singletons[name]
        key = self._bindings.get(name, "live")
        cls = _REGISTRY.get(key, LiveProcessor)
        inst = cls()
        self._singletons[name] = inst
        return inst


def build_container(config_path: str) -> Container:
    path = Path(config_path)
    bindings = {"payment_processor": "live"}
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
        bindings.update(data.get("di_bindings", {}))
    return Container(bindings)
