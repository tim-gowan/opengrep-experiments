"""
Partner drop-in under third_party/ with a local diagnostics hook (lab).
"""

from __future__ import annotations

import subprocess


def partner_diag(cmd: str) -> str:
    # #FVULN-a118vend
    completed = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
    return completed.stdout
