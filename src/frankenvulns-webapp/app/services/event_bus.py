"""
Pattern #42 — event-bus publisher-to-subscriber flows.

Realistic scenario: in-process pub/sub for order.updated; a subscriber builds
a shell audit command from event fields (legacy compliance exporter).
"""

from __future__ import annotations

import subprocess
from collections import defaultdict
from typing import Any, Callable

_SUBS: dict[str, list[Callable[[dict[str, Any]], None]]] = defaultdict(list)


def subscribe(topic: str, handler: Callable[[dict[str, Any]], None]) -> None:
    _SUBS[topic].append(handler)


def publish(topic: str, payload: dict[str, Any]) -> None:
    for handler in _SUBS.get(topic, []):
        handler(payload)


def _audit_subscriber(payload: dict[str, Any]) -> None:
    detail = str(payload.get("detail", ""))
    # #FVULN-c142bus1
    subprocess.run(f"echo AUDIT:{detail}", shell=True, check=False, timeout=5)


def wire_default_subscribers() -> None:
    subscribe("order.updated", _audit_subscriber)
