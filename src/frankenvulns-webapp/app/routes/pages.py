"""HTML page routes for the ShopOps console."""

from __future__ import annotations

import json
from pathlib import Path

from flask import Blueprint, current_app, render_template, request

from app.services.template_sql import execute_sql, render_sql

bp = Blueprint("pages", __name__)


@bp.get("/")
def index():
    return render_template("index.html", nav="home")


@bp.get("/search")
def search():
    """
    Ops dashboard order search. SQL text is built in
    queries/order_search.sql.jinja2 from the filter.
    """
    q = request.args.get("q", "")
    sql = render_sql("queries/order_search.sql.jinja2", q=q) if q != "" or "q" in request.args else ""
    rows = []
    error = ""
    if sql:
        try:
            rows = execute_sql(sql)
        except Exception as exc:  # noqa: BLE001 — lab surface
            error = str(exc)
    return render_template(
        "search_results.jinja2",
        nav="orders",
        q=q,
        sql=sql or "(enter a filter)",
        rows=rows,
        error=error,
    )


@bp.get("/profile")
def profile():
    """Customer display-name widget (intentionally uses |safe in the template)."""
    name = request.args.get("name", "guest")
    bio = request.args.get("bio", "")
    return render_template("profile.html", nav="customer", name=name, bio=bio)


@bp.get("/report")
def report():
    """Report lookup; SQL lives in the included partial."""
    report_id = request.args.get("id", "1")
    sql = render_sql("reports/_query_partial.jinja2", report_id=report_id)
    rows = []
    error = ""
    try:
        rows = execute_sql(sql)
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
    return render_template(
        "reports/base_report.jinja2",
        nav="reports",
        report_id=report_id,
        sql=sql,
        rows=rows,
        error=error,
    )


@bp.get("/tools")
def tools():
    return render_template("tools.html", nav="tools")


@bp.get("/config")
def config_page():
    path = Path(current_app.config["APP_CONFIG_PATH"])
    data = {}
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
    rows = []
    for key, value in data.items():
        if key.startswith("_"):
            continue
        rows.append((key, json.dumps(value) if not isinstance(value, str) else value))
    return render_template(
        "config.html",
        nav="config",
        config_path=str(path),
        rows=rows,
    )
