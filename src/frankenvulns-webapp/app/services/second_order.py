"""
Pattern #45 — second-order injection (store in one request, execute in another).

Realistic scenario: support "macros" saved as HTML snippets and later rendered
into an internal case view — classic stored XSS / second-order sink split.
"""

from __future__ import annotations

import sqlite3
import uuid
from pathlib import Path

_DB = Path(__file__).resolve().parents[2] / "data" / "shopops.db"


def _connect(database_url: str | None = None) -> sqlite3.Connection:
    _DB.parent.mkdir(parents=True, exist_ok=True)
    return sqlite3.connect(_DB)


def ensure_schema(database_url: str | None = None) -> None:
    conn = _connect(database_url)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS notes (id TEXT PRIMARY KEY, title TEXT, body TEXT)"
        )
        conn.commit()
    finally:
        conn.close()


def store_note(title: str, body: str) -> str:
    note_id = uuid.uuid4().hex
    conn = _connect()
    try:
        # Storage site — not the sink; attacker content parked for later.
        conn.execute(
            "INSERT INTO notes (id, title, body) VALUES (?, ?, ?)",
            (note_id, title, body),
        )
        conn.commit()
    finally:
        conn.close()
    return note_id


def render_note(note_id: str) -> str:
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT title, body FROM notes WHERE id = ?", (note_id,)
        ).fetchone()
    finally:
        conn.close()
    if not row:
        return "<p>missing</p>"
    title, body = row
    # #FVULN-c145so01
    return f"<article><h1>{title}</h1><div>{body}</div></article>"
