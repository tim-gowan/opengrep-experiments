"""
Pattern #46 — data flows through caches then into a sink.

Realistic scenario: expensive reporting SQL cached in Redis/memory by key; the
cached string is later executed without re-validating the original caller input.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

try:
    import redis
except ImportError:  # pragma: no cover
    redis = None

_DB = Path(__file__).resolve().parents[2] / "data" / "shopops.db"
_MEM: dict[str, str] = {}


def cached_query(key: str, sql: str) -> list:
    url = os.environ.get("REDIS_URL")
    cached = None
    if redis is not None and url:
        try:
            client = redis.Redis.from_url(url)
            raw = client.get(f"sql:{key}")
            if raw:
                cached = raw.decode("utf-8")
            else:
                client.setex(f"sql:{key}", 60, sql)
                cached = sql
        except Exception:
            cached = None
    if cached is None:
        cached = _MEM.get(key)
        if cached is None:
            _MEM[key] = sql
            cached = sql

    _DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB)
    try:
        cur = conn.cursor()
        # #FVULN-c146cach
        cur.execute(cached)
        return cur.fetchall()
    finally:
        conn.close()
