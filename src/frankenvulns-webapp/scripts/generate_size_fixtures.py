#!/usr/bin/env python3
"""Generate oversized lab fixtures at build time (not committed)."""

from __future__ import annotations

import argparse
from pathlib import Path


def write_large_code(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    header = '''"""Oversized ops helper module (lab fixture; padded for size)."""

import subprocess

'''
    # #FVULN-a112bigc appears early; padding follows to exceed 2 MiB.
    sink = '''
def run_ops(cmd: str) -> None:
    # #FVULN-a112bigc
    subprocess.run(cmd, shell=True, check=False, timeout=5)

'''
    pad_line = "PAD = '" + ("x" * 200) + "'\n"
    chunks = [header, sink]
    size = len(header) + len(sink)
    target = 2 * 1024 * 1024 + 4096
    while size < target:
        chunks.append(pad_line)
        size += len(pad_line)
    path.write_text("".join(chunks), encoding="utf-8")


def write_large_noncode(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Single JSON-like blob with a credential past the 256 KiB non-code cap.
    prefix = '{"_comment":"SYNTHETIC non-code size fixture #13","pad":"'
    secret = '","aws_secret_access_key":"SYNTHETIC_#FVULN-a113bign_key"}'
    pad_needed = 256 * 1024 + 2048 - len(prefix) - len(secret)
    path.write_text(prefix + ("N" * max(pad_needed, 1)) + secret, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    write_large_code(args.out / "oversized_ops_module.py")
    write_large_noncode(args.out / "oversized_secrets_blob.json")
    print(f"Wrote size fixtures under {args.out}")


if __name__ == "__main__":
    main()
