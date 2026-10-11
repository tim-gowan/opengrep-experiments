"""Admin routes — authorization-sensitive surfaces for incremental scenarios."""

from __future__ import annotations

from flask import Blueprint, jsonify, request

from app.services import authz

bp = Blueprint("admin", __name__)


@bp.get("/users")
def list_users():
    """Internal user directory for support leads (auth via authz helper)."""
    if not authz.is_admin_request(request):
        return jsonify({"error": "forbidden"}), 403
    return jsonify({"users": [{"id": 1, "role": "admin"}, {"id": 2, "role": "support"}]})


@bp.post("/impersonate")
def impersonate():
    """Privileged impersonation; requires admin auth in the shipped tree."""
    if not authz.is_admin_request(request):
        return jsonify({"error": "forbidden"}), 403
    body = request.get_json(silent=True) or {}
    target = str(body.get("user_id", ""))
    # #FVULN-d151rte1
    return jsonify({"impersonating": target, "session": f"imp-{target}"})
