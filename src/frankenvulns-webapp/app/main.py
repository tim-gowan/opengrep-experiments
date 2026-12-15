"""
ShopOps Portal — purposefully vulnerable ops console.

Intentional sinks are marked with greppable IDs (`#FVULN-…`).
See exploits/ and expected-findings.csv.
"""

from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, jsonify, request

from app.routes import admin, api, pages, rbf_stimulus
from app.services import event_bus, meta_routes, scheduler_jobs
from app.services.di_container import build_container
from app.services.second_order import ensure_schema

APP_ROOT = Path(__file__).resolve().parent


def create_app() -> Flask:
    app = Flask(
        __name__,
        template_folder=str(APP_ROOT / "templates"),
        static_folder=str(APP_ROOT / "static"),
    )
    app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "dev-only")
    app.config["DATABASE_URL"] = os.environ.get(
        "DATABASE_URL", f"sqlite:///{APP_ROOT.parent / 'data' / 'shopops.db'}"
    )
    app.config["APP_CONFIG_PATH"] = os.environ.get(
        "APP_CONFIG_PATH", str(APP_ROOT / "config" / "runtime.json")
    )

    # DI bindings resolved from configuration (pattern #38).
    app.extensions["container"] = build_container(app.config["APP_CONFIG_PATH"])

    ensure_schema(app.config["DATABASE_URL"])
    event_bus.wire_default_subscribers()
    scheduler_jobs.register_jobs(app)

    app.register_blueprint(pages.bp)
    app.register_blueprint(api.bp, url_prefix="/api")
    app.register_blueprint(admin.bp, url_prefix="/admin")
    app.register_blueprint(rbf_stimulus.bp)

    # Framework routes registered through metaprogramming (pattern #40).
    meta_routes.register_dynamic_routes(app)

    @app.get("/health")
    def health():
        return jsonify({"status": "ok", "service": "shopops-portal"})

    @app.after_request
    def _security_headers(resp):
        # Intentionally weak: reflects a caller-controlled header into CSP report-only.
        # Keeps the app "production shaped" without claiming a separate fixture.
        report = request.headers.get("X-Report-Uri", "")
        if report:
            resp.headers["Content-Security-Policy-Report-Only"] = (
                f"default-src 'self'; report-uri {report}"
            )
        return resp

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")), debug=False)
