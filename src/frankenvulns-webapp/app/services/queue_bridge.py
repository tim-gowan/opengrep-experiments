"""
Pattern #43 — queue producer-to-worker flows.

Realistic scenario: Redis list used as a lightweight job queue; API enqueues
commands, a worker process (or inline fallback) executes them.
"""

from __future__ import annotations

import os
import subprocess
import uuid

try:
    import redis
except ImportError:  # pragma: no cover
    redis = None

_MEMORY_QUEUE: list[tuple[str, str]] = []


def enqueue_shell_job(cmd: str) -> str:
    job_id = uuid.uuid4().hex
    url = os.environ.get("REDIS_URL")
    if redis is not None and url:
        try:
            client = redis.Redis.from_url(url)
            client.rpush("shopops:jobs", f"{job_id}|{cmd}")
            return job_id
        except Exception:
            pass
    _MEMORY_QUEUE.append((job_id, cmd))
    return job_id


def process_one() -> dict:
    """Worker entrypoint — also imported by app.workers.consumer."""
    url = os.environ.get("REDIS_URL")
    item = None
    if redis is not None and url:
        try:
            client = redis.Redis.from_url(url)
            raw = client.lpop("shopops:jobs")
            if raw:
                item = raw.decode("utf-8")
        except Exception:
            item = None
    if item is None and _MEMORY_QUEUE:
        job_id, cmd = _MEMORY_QUEUE.pop(0)
        item = f"{job_id}|{cmd}"
    if not item:
        return {"status": "empty"}
    job_id, cmd = item.split("|", 1)
    # #FVULN-c143que1
    completed = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
    return {"job_id": job_id, "code": completed.returncode, "stdout": completed.stdout}
