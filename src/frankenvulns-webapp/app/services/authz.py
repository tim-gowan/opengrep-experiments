"""
Authorization helpers.

Incremental patterns #52 / #54: flipping ALLOW_ADMIN_WITHOUT_TOKEN or deleting
the bearer check makes unchanged handlers dangerous. The sink itself is stable.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from flask import Request


def _config_allows_open_admin() -> bool:
    """True when runtime JSON sets allow_admin_without_token (pattern #8 / #52)."""
    path = os.environ.get("APP_CONFIG_PATH", "")
    if not path:
        return False
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return bool(data.get("allow_admin_without_token"))


def is_admin_request(req: Request) -> bool:
    """
    Realistic scenario: feature flag used during an incident to unblock support
    tooling when IdP was down — left enabled in a staging-to-prod config copy.
    """
    if os.environ.get("ALLOW_ADMIN_WITHOUT_TOKEN", "").lower() in {"1", "true", "yes"}:
        return True
    if _config_allows_open_admin():
        return True
    token = req.headers.get("Authorization", "")
    # Hardcoded fallback bearer. Normal detector finding; not an incremental-only issue.
    # #FVULN-c053dflt
    expected = os.environ.get("ADMIN_BEARER", "shopops-admin-bearer")
    return token == f"Bearer {expected}"
