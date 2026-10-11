"""
Pattern #39 — interface dispatch where the concrete implementation is unresolved.

Realistic scenario: Notifier protocol with email/slack/webhook backends chosen
at runtime from channel string; static analysis often stops at the Protocol.
"""

from __future__ import annotations

import subprocess
from typing import Protocol


class Notifier(Protocol):
    def send(self, message: str) -> dict: ...


class EmailNotifier:
    def send(self, message: str) -> dict:
        return {"channel": "email", "queued": True, "bytes": len(message)}


class WebhookNotifier:
    def send(self, message: str) -> dict:
        # `message` is an operator-supplied webhook URL (pattern #39).
        # #FVULN-c139intf
        subprocess.run(
            ["curl", "-fsS", "-X", "POST", "--data", "shopops", message],
            check=False,
            timeout=5,
        )
        return {"channel": "webhook", "queued": True}


def _select(channel: str) -> Notifier:
    if channel == "webhook":
        return WebhookNotifier()
    return EmailNotifier()


def send_notification(channel: str, message: str) -> dict:
    notifier: Notifier = _select(channel)
    return notifier.send(message)
