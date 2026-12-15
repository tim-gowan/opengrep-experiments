#!/usr/bin/env python3
"""Regenerate derived fixtures and expected-findings.csv."""

from __future__ import annotations

import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = Path(__file__).resolve().parent


def main() -> None:
    sys.path.insert(0, str(SCRIPTS))
    god = runpy.run_path(str(SCRIPTS / "generate_god_service.py"))
    god["main"]()

    sys.argv = [
        "generate_size_fixtures.py",
        "--out",
        str(ROOT / "fixtures" / "large"),
    ]
    size = runpy.run_path(str(SCRIPTS / "generate_size_fixtures.py"))
    size["main"]()

    pack = ROOT / "app" / "static" / "dist" / "portal.pack.js"
    pack.parent.mkdir(parents=True, exist_ok=True)
    # One line, >4 KiB, average line length >2000 bytes: minified and structureless.
    body = "function n(v){return v==null?'':String(v);}" * 130
    sink = 'document.getElementById("note").innerHTML=noteHtml;/*#FVULN-a116min1*/'
    pack.write_text(body + sink, encoding="utf-8")
    print(f"Wrote {pack} ({pack.stat().st_size} bytes)")

    exploits = runpy.run_path(str(SCRIPTS / "generate_exploits.py"))
    exploits["main"]()

    rbf = runpy.run_path(str(SCRIPTS / "generate_rbf_fixtures.py"))
    rbf["main"]()

    emit = runpy.run_path(str(SCRIPTS / "emit_expected_csv.py"))
    emit["main"]()


if __name__ == "__main__":
    main()
