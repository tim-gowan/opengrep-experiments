"""
Pattern #33 — source and sink separated by a long wrapper chain.

Realistic scenario: order lookup passes through API DTO → domain command →
repository adapter → legacy SQL executor used by finance exports.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

_DB = Path(__file__).resolve().parents[2] / "data" / "shopops.db"


def lookup_order(order_ref: str):
    return _layer_a(order_ref)


def _layer_a(order_ref: str):
    return _layer_b({"ref": order_ref})


def _layer_b(payload: dict):
    return _layer_c(payload.get("ref", ""))


def _layer_c(ref: str):
    return _layer_d(ref.strip())


def _layer_d(ref: str):
    return _layer_e(ref)


def _layer_e(ref: str):
    return _layer_f(ref)


def _layer_f(ref: str):
    return _execute_lookup(ref)


def _execute_lookup(ref: str):
    _DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB)
    try:
        cur = conn.cursor()
        cur.execute(
            "CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, ref TEXT)"
        )
        # #FVULN-c133wrap
        cur.execute(f"SELECT id, ref FROM orders WHERE ref = '{ref}'")
        return cur.fetchall()
    finally:
        conn.close()
