"""
Worker process entry — consumes jobs enqueued by the API (pattern #43).

Realistic scenario: separate container runs this loop; call-graph rooted at the
Flask request never sees the sink unless cross-process edges are modeled.
"""

from __future__ import annotations

import time

from app.services.queue_bridge import process_one


def main() -> None:
    while True:
        result = process_one()
        if result.get("status") == "empty":
            time.sleep(1)
        else:
            print(result)


if __name__ == "__main__":
    main()
