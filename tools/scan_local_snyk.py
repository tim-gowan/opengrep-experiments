#!/usr/bin/env python3
"""Batch Snyk Code scans for curated local repos → work/sarif/local/*.sarif."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def find_snyk() -> str:
    env = os.environ.get("SNYK_PATH")
    if env and Path(env).exists():
        return env
    which = shutil.which("snyk")
    if which:
        return which
    win = Path(r"G:\Tools\snyk\snyk.exe")
    if win.exists():
        return str(win)
    raise FileNotFoundError("snyk CLI not found; set SNYK_PATH or install snyk")


def ensure_clone(entry: dict, repo_root: Path) -> Path | None:
    path = Path(entry["path"])
    if not path.is_absolute():
        path = repo_root / path
    if path.exists():
        return path
    if not entry.get("clone") or not entry.get("url"):
        print(f"SKIP missing path (no clone): {path}", file=sys.stderr)
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    print(f"CLONE {entry['url']} → {path}", file=sys.stderr)
    subprocess.run(
        ["git", "clone", "--depth", "1", "--filter=blob:none", entry["url"], str(path)],
        check=False,
    )
    return path if path.exists() else None


def scan_repo(snyk: str, name: str, path: Path, out_sarif: Path) -> dict:
    out_sarif.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        snyk,
        "code",
        "test",
        str(path),
        f"--sarif-file-output={out_sarif}",
    ]
    print(f"SCAN {name}: {' '.join(cmd)}", file=sys.stderr)
    proc = subprocess.run(cmd, capture_output=True, text=True)
    ok = out_sarif.exists() and out_sarif.stat().st_size > 0
    return {
        "name": name,
        "path": str(path),
        "sarif": str(out_sarif) if ok else None,
        "returncode": proc.returncode,
        "ok": ok,
        "stderr_tail": (proc.stderr or proc.stdout or "")[-500:],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        default=str(REPO_ROOT / "config" / "scan-manifest.json"),
    )
    parser.add_argument("--only", nargs="*", default=None, help="Limit to repo names")
    parser.add_argument("--force", action="store_true", help="Rescan even if SARIF exists")
    parser.add_argument(
        "--report",
        default=str(REPO_ROOT / "work" / "sarif" / "local" / "scan-report.json"),
    )
    args = parser.parse_args()

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    out_dir = REPO_ROOT / manifest.get("snyk_output_dir", "work/sarif/local")
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        snyk = find_snyk()
    except FileNotFoundError as exc:
        print(exc, file=sys.stderr)
        return 1

    results = []
    for entry in manifest.get("repos", []):
        if not entry.get("enabled", True):
            continue
        name = entry["name"]
        if args.only and name not in args.only:
            continue
        path = ensure_clone(entry, REPO_ROOT)
        if path is None:
            results.append({"name": name, "ok": False, "error": "missing"})
            continue
        sarif = out_dir / f"{name}.sarif"
        if sarif.exists() and not args.force:
            print(f"SKIP existing {sarif}", file=sys.stderr)
            results.append({"name": name, "path": str(path), "sarif": str(sarif), "ok": True, "skipped": True})
            continue
        results.append(scan_repo(snyk, name, path, sarif))

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    ok_n = sum(1 for r in results if r.get("ok"))
    print(f"Scanned/retained {ok_n}/{len(results)}; report → {report_path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
