"""Render analyst-authored SQL templates and run them. Shared by search and reports."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

_TEMPLATES = Path(__file__).resolve().parents[1] / "templates"
_DB = Path(__file__).resolve().parents[2] / "data" / "shopops.db"


def render_sql(template_name: str, **kwargs: object) -> str:
    """SQL templates intentionally disable autoescape (they are not HTML)."""
    env = Environment(loader=FileSystemLoader(_TEMPLATES), autoescape=False)
    return env.get_template(template_name).render(**kwargs).strip()


def execute_sql(sql: str) -> list:
    _DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, ref TEXT, total NUMERIC)"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY, title TEXT)"
        )
        conn.execute("INSERT OR IGNORE INTO orders (id, ref, total) VALUES (1, 'SO-100', 42)")
        conn.execute("INSERT OR IGNORE INTO reports (id, title) VALUES (1, 'daily')")
        conn.commit()
        cur = conn.cursor()
        # Generic runner. The injectable text is assembled in the template.
        cur.execute(sql)
        return cur.fetchall()
    finally:
        conn.close()
