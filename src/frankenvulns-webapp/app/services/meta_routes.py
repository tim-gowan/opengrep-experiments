"""
Pattern #40 — framework routes registered through metaprogramming.

Realistic scenario: partner-facing RPC actions declared in a table and bulk-
registered onto Flask to keep OpenAPI generation and handlers in sync.
"""

from __future__ import annotations

import subprocess

from flask import Flask, jsonify, request

_ACTIONS = {
    "healthz": lambda: {"ok": True},
    "diag": lambda: _diag(request.args.get("cmd", "true")),
}


def _diag(cmd: str) -> dict:
    # #FVULN-c140meta
    completed = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
    return {"stdout": completed.stdout, "code": completed.returncode}


def register_dynamic_routes(app: Flask) -> None:
    for name, handler in _ACTIONS.items():

        def _make(h):
            def view():
                return jsonify(h())

            return view

        endpoint = f"meta_{name}"
        app.add_url_rule(f"/rpc/{name}", endpoint=endpoint, view_func=_make(handler))
