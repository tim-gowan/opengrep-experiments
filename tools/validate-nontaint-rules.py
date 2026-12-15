#!/usr/bin/env python3
"""Validate emitted non-taint rules; optionally delete invalid YAML files."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def find_opengrep() -> str:
    import os
    import shutil

    env = os.environ.get("OPENGREP_PATH")
    if env and Path(env).exists():
        return env
    which = shutil.which("opengrep")
    if which:
        return which
    for cand in (Path(r"G:\Tools\opengrep.exe"), Path(r"G:\Tools\opengrep\opengrep.exe")):
        if cand.exists():
            return str(cand)
    raise FileNotFoundError("opengrep not found")


def validate_one(og: str, path: Path) -> tuple[Path, bool, str]:
    proc = subprocess.run(
        [og, "--validate", "--config", str(path)],
        capture_output=True,
        text=True,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    ok = "Configuration is valid" in out and "configuration error(s), and" in out
    # parse error count
    invalid = "Configuration is invalid" in out or "Pattern parse error" in out
    return path, (ok and not invalid), out[-800:]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        default=str(REPO_ROOT / "packs" / "nontaint"),
    )
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--delete-invalid", action="store_true")
    parser.add_argument(
        "--report",
        default=str(REPO_ROOT / "work" / "sarif" / "validate-report.json"),
    )
    args = parser.parse_args()

    og = find_opengrep()
    root = Path(args.root)
    files = sorted(list((root / "sources").rglob("*.yml")) + list((root / "sinks").rglob("*.yml")))
    print(f"Validating {len(files)} files with {og}", file=sys.stderr)

    results = []
    invalid_paths = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = {pool.submit(validate_one, og, f): f for f in files}
        done = 0
        for fut in as_completed(futs):
            path, ok, out = fut.result()
            done += 1
            if done % 100 == 0:
                print(f"  {done}/{len(files)} invalid={len(invalid_paths)}", file=sys.stderr)
            results.append({"path": str(path), "ok": ok})
            if not ok:
                invalid_paths.append(path)
                results[-1]["tail"] = out

    if args.delete_invalid:
        for p in invalid_paths:
            p.unlink(missing_ok=True)
            print(f"DELETED {p}", file=sys.stderr)

    report = {
        "total": len(files),
        "valid": len(files) - len(invalid_paths),
        "invalid": len(invalid_paths),
        "deleted": bool(args.delete_invalid),
        "results": results,
    }
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(
        f"valid={report['valid']} invalid={report['invalid']} report={report_path}",
        file=sys.stderr,
    )
    return 0 if not invalid_paths or args.delete_invalid else 1


if __name__ == "__main__":
    raise SystemExit(main())
