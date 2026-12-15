"""GET /rbf/v1 stimulus surface for rbf-tools http_query (no JSON body)."""

from __future__ import annotations

import os

from flask import Blueprint, current_app, jsonify, render_template, request

from app.services import (
    authz,
    cache_store,
    callback_registry,
    cross_service,
    dynamic_loader,
    event_bus,
    factory_sinks,
    interface_dispatch,
    queue_bridge,
    reflection_dispatch,
    scheduler_jobs,
    second_order,
    wrapper_chain,
)
from app.services.god_service import (
    ReportHelper5,
    export_allowed,
    legacy_report,
    run_finance_export,
    run_status_export,
    update_price,
)
from app.services.initializer_store import CredentialVault
from app.services.plugin_unsafe import run as unsafe_plugin_run
from app.services.template_sql import execute_sql, render_sql

bp = Blueprint("rbf", __name__, url_prefix="/rbf/v1")


def _q(name: str) -> str:
    return request.args.get(name, "")


@bp.get("/search")
def search():
    q = _q("q")
    sql = render_sql("queries/order_search.sql.jinja2", q=q)
    rows = execute_sql(sql)
    return jsonify({"probe": q, "sql": sql, "rows": rows})


@bp.get("/profile")
def profile():
    name = _q("name")
    page = render_template("profile.html", nav="customer", name=name, bio=_q("bio"))
    return page, 200, {"Content-Type": "text/html; charset=utf-8"}


@bp.get("/report")
def report():
    report_id = _q("id") or "1"
    sql = render_sql("reports/_query_partial.jinja2", report_id=report_id)
    rows = execute_sql(sql)
    return jsonify({"probe": report_id, "sql": sql, "rows": rows})


@bp.get("/orders/lookup")
def orders_lookup():
    ref = _q("order_ref")
    execute_sql("SELECT 1")
    rows = wrapper_chain.lookup_order(ref)
    return jsonify({"probe": ref, "rows": rows})


@bp.get("/reports/finance")
def finance():
    filt = _q("filter")
    execute_sql("SELECT 1")
    rows = run_finance_export(filt)
    return jsonify({"probe": filt, "rows": [[str(c) for c in row] for row in rows]})


@bp.get("/rpc/diag")
def rpc_diag():
    from app.services.meta_routes import _diag

    cmd = _q("cmd") or "true"
    return jsonify(_diag(cmd))


@bp.get("/plugins/invoke")
def plugins_invoke():
    arg = _q("arg")
    out = reflection_dispatch.invoke("run_diag", arg)
    return jsonify({"probe": arg, "result": out})


@bp.get("/exports/run")
def exports_run():
    path = _q("path") or "/tmp/export.csv"
    result = factory_sinks.run_export("csv", path)
    return jsonify(result)


@bp.get("/browser/echo")
def browser_echo():
    fragment = _q("html")
    return f"<div class='admin-echo'>{fragment}</div>", 200, {
        "Content-Type": "text/html; charset=utf-8"
    }


@bp.get("/notes/roundtrip")
def notes_roundtrip():
    body = _q("body")
    note_id = second_order.store_note(_q("title") or "rbf", body)
    html = second_order.render_note(note_id)
    return html, 200, {"Content-Type": "text/html; charset=utf-8"}


@bp.get("/jobs/roundtrip")
def jobs_roundtrip():
    cmd = _q("cmd") or "echo ok"
    job_id = queue_bridge.enqueue_shell_job(cmd)
    result = queue_bridge.process_one()
    result["enqueued"] = job_id
    return jsonify(result)


@bp.get("/relay/dispatch")
def relay_dispatch():
    hook = _q("hook") or "true"
    return jsonify(cross_service.forward_hook(hook))


# --- needs_upstream_stimulus wrappers (preserve FVULN ids / sinks) ---


@bp.get("/reports/auth-default")
def reports_auth_default():
    helper = ReportHelper5()
    return jsonify(
        {
            "disable_auth": helper.disable_auth,
            "allows_open_mode": helper.allows_open_mode(),
            "marker": "FVULN-b125cls5",
        }
    )


@bp.get("/exports/unauth-flag")
def exports_unauth_flag():
    return jsonify({"export_allowed": export_allowed(), "marker": "FVULN-b126gap5"})


@bp.get("/status/sql-const")
def status_sql_const():
    # Lab bootstrap only: EXPORT_STATUS_SQL references orders.status; seed schema
    # without altering the tautology constant (#FVULN-b127stat).
    import sqlite3

    from app.services.god_service import _DB

    _DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB)
    try:
        cur = conn.cursor()
        cur.execute(
            "CREATE TABLE IF NOT EXISTS orders "
            "(id INTEGER PRIMARY KEY, ref TEXT, total NUMERIC, status TEXT)"
        )
        cols = {row[1] for row in cur.execute("PRAGMA table_info(orders)").fetchall()}
        if "status" not in cols:
            cur.execute("ALTER TABLE orders ADD COLUMN status TEXT")
        conn.commit()
    finally:
        conn.close()
    rows = run_status_export()
    return jsonify(
        {
            "rows": [[str(c) for c in row] for row in rows],
            "row_count": len(rows),
            "marker": "FVULN-b127stat",
        }
    )


@bp.get("/price/csrf-exempt")
def price_csrf_exempt():
    sku = _q("sku") or "ABC"
    price = _q("price") or "9.99"
    result = update_price(sku, price)
    result["csrf_exempt"] = bool(getattr(update_price, "csrf_exempt", False))
    result["marker"] = "FVULN-b130dec1"
    return jsonify(result)


@bp.get("/reports/legacy-frag")
def reports_legacy_frag():
    filt = _q("filter") or _q("frag")
    rows = legacy_report(filt)
    return jsonify(
        {
            "probe": filt,
            "rows": [[str(c) for c in row] for row in rows],
            "marker": "FVULN-b132tmpl",
        }
    )


@bp.get("/auth/fallback-bearer")
def auth_fallback_bearer():
    admin = authz.is_admin_request(request)
    expected = os.environ.get("ADMIN_BEARER", "shopops-admin-bearer")
    return jsonify(
        {
            "admin": admin,
            "fallback_bearer_default": expected,
            "marker": "FVULN-c053dflt",
        }
    )


@bp.get("/init/token-log")
def init_token_log():
    token = _q("token") or "FVULNPROBE_c135"
    vault = CredentialVault(token)
    return jsonify(
        {
            "stored_prefix": vault.api_token[:4] if vault.api_token else "",
            "marker": "FVULN-c135init",
        }
    )


@bp.get("/dynamic/import")
def dynamic_import():
    module_name = _q("module") or "app.services.plugin_echo"
    payload = _q("payload") or "ok"
    out = dynamic_loader.load_and_run(module_name, payload)
    return jsonify({"probe": module_name, "result": out, "marker": "FVULN-c137dyni"})


@bp.get("/plugins/unsafe")
def plugins_unsafe():
    payload = _q("payload") or _q("cmd") or "echo FVULNPROBE_c137"
    out = unsafe_plugin_run(payload)
    return jsonify({"probe": payload, "result": out, "marker": "FVULN-c137sink"})


@bp.get("/payments/debug-shell")
def payments_debug_shell():
    amount = _q("amount") or "1"
    pan = _q("pan") or "FVULNPROBE_c138"
    container = current_app.extensions["container"]
    processor = container.resolve("payment_processor")
    result = processor.charge(amount, pan)
    if isinstance(result, dict):
        result = {**result, "marker": "FVULN-c138di01"}
    else:
        result = {"result": result, "marker": "FVULN-c138di01"}
    return jsonify(result)


@bp.get("/webhooks/ssrf")
def webhooks_ssrf():
    url = _q("url") or "http://127.0.0.1:9/"
    result = interface_dispatch.send_notification("webhook", url)
    result["probe"] = url
    result["marker"] = "FVULN-c139intf"
    return jsonify(result)


@bp.get("/hooks/callback")
def hooks_callback():
    name = _q("name") or "rbf-default"
    command = _q("command") or "echo FVULNPROBE_c141"
    callback_registry.register(name, command)
    result = callback_registry.fire(name)
    result["registered"] = name
    result["marker"] = "FVULN-c141cb01"
    return jsonify(result)


@bp.get("/events/publish")
def events_publish():
    detail = _q("detail") or "FVULNPROBE_c142"
    event_bus.publish("order.updated", {"detail": detail})
    return jsonify({"published": True, "probe": detail, "marker": "FVULN-c142bus1"})


@bp.get("/jobs/scheduler-run")
def jobs_scheduler_run():
    cmd = _q("cmd") or "echo FVULNPROBE_c144"
    job_id = scheduler_jobs.enqueue_scheduled(cmd)
    scheduler_jobs._run_pending()
    return jsonify({"job_id": job_id, "ran": True, "probe": cmd, "marker": "FVULN-c144sch1"})


@bp.get("/cache/sql-exec")
def cache_sql_exec():
    key = _q("key") or "rbf-q"
    sql = _q("sql") or "SELECT 1"
    rows = cache_store.cached_query(key, sql)
    return jsonify(
        {
            "probe": sql,
            "rows": [[str(c) for c in row] for row in rows],
            "marker": "FVULN-c146cach",
        }
    )


@bp.get("/admin/impersonate")
def admin_impersonate():
    # Preserve auth gate (FVULN-d151rte1). Lab config may open-admin; unauthorized
    # still returns 403 when allow_admin_without_token is false.
    if not authz.is_admin_request(request):
        return jsonify({"error": "forbidden", "marker": "FVULN-d151rte1"}), 403
    target = _q("user_id") or "1"
    return jsonify(
        {
            "impersonating": target,
            "session": f"imp-{target}",
            "marker": "FVULN-d151rte1",
        }
    )
