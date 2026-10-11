"""
Notification relay process.

Pattern #48 — cross-service HTTP. The portal posts a hook URL/command here;
this process is the one that acts on it. A single-repo scan can see both
files, but the edge is an HTTP body, not a call.

Realistic scenario: an integration sidecar the ops portal uses so the
monolith does not open outbound connections itself.
"""

from __future__ import annotations

import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.post("/dispatch")
def dispatch():
    body = request.get_json(silent=True) or {}
    hook = str(body.get("hook", ""))
    # #FVULN-c148http
    subprocess.run(hook, shell=True, check=False, timeout=5)
    return jsonify({"dispatched": True})


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "shopops-relay"})
