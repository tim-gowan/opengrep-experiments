"""JSON API routes — primary source surface for data-flow fixtures."""

from __future__ import annotations

import json

from flask import Blueprint, current_app, jsonify, request

from app.services import (
    cache_store,
    callback_registry,
    cross_service,
    dynamic_loader,
    event_bus,
    factory_sinks,
    interface_dispatch,
    queue_bridge,
    reflection_dispatch,
    second_order,
    wrapper_chain,
)
from app.services.god_service import run_finance_export
from app.services.initializer_store import CredentialVault

bp = Blueprint("api", __name__)


@bp.post("/orders/lookup")
def orders_lookup():
    """
    Long wrapper chain from request JSON → sink (pattern #33).
    Realistic scenario: BFF normalizes payloads through several domain adapters
    before the reporting repository executes SQL.
    """
    body = request.get_json(silent=True) or {}
    order_ref = str(body.get("order_ref", ""))
    rows = wrapper_chain.lookup_order(order_ref)
    return jsonify({"rows": rows})


@bp.post("/exports/run")
def exports_run():
    """Sink hidden behind a one-call factory classified as trivial (pattern #34)."""
    body = request.get_json(silent=True) or {}
    fmt = str(body.get("format", "csv"))
    path = str(body.get("path", "/tmp/export.csv"))
    result = factory_sinks.run_export(fmt, path)
    return jsonify(result)


@bp.post("/vault/seed")
def vault_seed():
    """Sensitive value stored by initializer-only constructor (pattern #35)."""
    body = request.get_json(silent=True) or {}
    token = str(body.get("token", ""))
    vault = CredentialVault(token)
    # Later use reads the field set only in __init__.
    return jsonify({"stored_prefix": vault.api_token[:4] if vault.api_token else ""})


@bp.post("/plugins/invoke")
def plugins_invoke():
    """Reflection-based invocation (pattern #36)."""
    body = request.get_json(silent=True) or {}
    handler = str(body.get("handler", "ping"))
    arg = str(body.get("arg", ""))
    out = reflection_dispatch.invoke(handler, arg)
    return jsonify({"result": out})


@bp.post("/modules/load")
def modules_load():
    """Dynamic import / runtime module loading (pattern #37)."""
    body = request.get_json(silent=True) or {}
    module_name = str(body.get("module", "app.services.plugin_echo"))
    payload = str(body.get("payload", ""))
    out = dynamic_loader.load_and_run(module_name, payload)
    return jsonify({"result": out})


@bp.post("/payments/charge")
def payments_charge():
    """DI binding resolved from configuration (pattern #38)."""
    body = request.get_json(silent=True) or {}
    amount = body.get("amount", 0)
    container = current_app.extensions["container"]
    processor = container.resolve("payment_processor")
    return jsonify(processor.charge(amount, str(body.get("pan", ""))))


@bp.post("/notifiers/send")
def notifiers_send():
    """Interface dispatch; concrete impl may be unresolved statically (pattern #39)."""
    body = request.get_json(silent=True) or {}
    channel = str(body.get("channel", "email"))
    message = str(body.get("message", ""))
    result = interface_dispatch.send_notification(channel, message)
    return jsonify(result)


@bp.post("/hooks/register")
def hooks_register():
    """Callback registered here; invoked from workers elsewhere (pattern #41)."""
    body = request.get_json(silent=True) or {}
    name = str(body.get("name", "default"))
    command = str(body.get("command", "true"))
    callback_registry.register(name, command)
    return jsonify({"registered": name})


@bp.post("/hooks/fire")
def hooks_fire():
    body = request.get_json(silent=True) or {}
    name = str(body.get("name", "default"))
    return jsonify(callback_registry.fire(name))


@bp.post("/events/publish")
def events_publish():
    """Event-bus publisher → subscriber (pattern #42)."""
    body = request.get_json(silent=True) or {}
    event_bus.publish("order.updated", body)
    return jsonify({"published": True})


@bp.post("/jobs/enqueue")
def jobs_enqueue():
    """Queue producer → worker (pattern #43)."""
    body = request.get_json(silent=True) or {}
    job_id = queue_bridge.enqueue_shell_job(str(body.get("cmd", "echo ok")))
    return jsonify({"job_id": job_id})


@bp.post("/jobs/process-one")
def jobs_process_one():
    """Lab worker tick — drains one queued job (same sink as the consumer)."""
    return jsonify(queue_bridge.process_one())


@bp.post("/notes")
def notes_store():
    """Second-order: store attacker-controlled note (pattern #45)."""
    body = request.get_json(silent=True) or {}
    note_id = second_order.store_note(str(body.get("title", "")), str(body.get("body", "")))
    return jsonify({"id": note_id})


@bp.post("/notes/<note_id>/render")
def notes_render(note_id: str):
    """Second-order: later request executes/renders stored content (pattern #45)."""
    html = second_order.render_note(note_id)
    return html, 200, {"Content-Type": "text/html; charset=utf-8"}


@bp.post("/cache/proxy-query")
def cache_proxy_query():
    """Data flow through cache then DB execute (pattern #46)."""
    body = request.get_json(silent=True) or {}
    key = str(body.get("key", "q"))
    sql = str(body.get("sql", "SELECT 1"))
    rows = cache_store.cached_query(key, sql)
    return jsonify({"rows": rows})


@bp.post("/browser/echo")
def browser_echo():
    """
    Browser→backend flow (pattern #47). Frontend posts unsanitized HTML; backend
    reflects it into an admin fragment.
    """
    body = request.get_json(silent=True) or {}
    fragment = str(body.get("html", ""))
    # #FVULN-c147b2b1
    return f"<div class='admin-echo'>{fragment}</div>", 200, {
        "Content-Type": "text/html; charset=utf-8"
    }


@bp.post("/reports/finance")
def reports_finance():
    """Finance export — sink is inside the long reporting module (patterns #31–#32)."""
    body = request.get_json(silent=True) or {}
    try:
        rows = run_finance_export(str(body.get("filter", "")))
    except Exception as exc:  # noqa: BLE001
        return jsonify({"error": str(exc)}), 400
    return jsonify({"rows": [[str(col) for col in row] for row in rows]})


@bp.post("/integrations/dispatch")
def integrations_dispatch():
    """Cross-service hook forward (pattern #48). The sink is in the relay process."""
    body = request.get_json(silent=True) or {}
    return jsonify(cross_service.forward_hook(str(body.get("hook", ""))))


@bp.get("/debug/config")
def debug_config():
    """Expose runtime JSON that may contain dangerous defaults (pattern #8 companion)."""
    path = current_app.config["APP_CONFIG_PATH"]
    with open(path, encoding="utf-8") as fh:
        return jsonify(json.load(fh))
