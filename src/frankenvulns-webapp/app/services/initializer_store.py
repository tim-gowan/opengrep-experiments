"""
Pattern #35 — sensitive value stored by an initializer-only constructor.

Realistic scenario: a Vault-backed client stores a short-lived API token on
`self` in `__init__` and later methods only read the field (no further assignment
sites for taint engines to latch onto).
"""

from __future__ import annotations

import logging

log = logging.getLogger(__name__)


class CredentialVault:
    def __init__(self, api_token: str) -> None:
        self.api_token = api_token
        # Debug logging left on from a payments incident. The value is written
        # only in __init__ (pattern #35). The log call itself is locally visible.
        # #FVULN-c135init
        log.warning("vault token loaded: %s", api_token)

    def authorization_header(self) -> str:
        return f"Bearer {self.api_token}"
