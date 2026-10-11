"""
Pattern #44 — scheduled jobs triggered outside the request call graph.

Realistic scenario: nightly reconciliation job registered at startup; payload
comes from a DB row written by an earlier request (often missed by request-
rooted taint).
"""

from __future__ import annotations

import sqlite3
import subprocess
import threading
import time
from pathlib import Path

from flask import Flask

_DB = Path(__file__).resolve().parents[2] / "data" / "shopops.db"
_STARTED = False


def _run_pending() -> None:
    _DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB)
    try:
        cur = conn.cursor()
        cur.execute(
            "CREATE TABLE IF NOT EXISTS scheduled_cmds (id INTEGER PRIMARY KEY, cmd TEXT, done INTEGER DEFAULT 0)"
        )
        rows = cur.execute(
            "SELECT id, cmd FROM scheduled_cmds WHERE done = 0 LIMIT 5"
        ).fetchall()
        for row_id, cmd in rows:
            # #FVULN-c144sch1
            subprocess.run(cmd, shell=True, check=False, timeout=5)
            cur.execute("UPDATE scheduled_cmds SET done = 1 WHERE id = ?", (row_id,))
        conn.commit()
    finally:
        conn.close()


def _loop(app: Flask) -> None:
    while True:
        with app.app_context():
            _run_pending()
        time.sleep(30)


def register_jobs(app: Flask) -> None:
    global _STARTED
    if _STARTED:
        return
    _STARTED = True
    if os_environ_truthy("SHOPOPS_ENABLE_SCHEDULER"):
        thread = threading.Thread(target=_loop, args=(app,), daemon=True)
        thread.start()


def os_environ_truthy(name: str) -> bool:
    import os

    return os.environ.get(name, "").lower() in {"1", "true", "yes"}


def enqueue_scheduled(cmd: str) -> int:
    _DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB)
    try:
        cur = conn.cursor()
        cur.execute(
            "CREATE TABLE IF NOT EXISTS scheduled_cmds (id INTEGER PRIMARY KEY, cmd TEXT, done INTEGER DEFAULT 0)"
        )
        cur.execute("INSERT INTO scheduled_cmds (cmd) VALUES (?)", (cmd,))
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()
