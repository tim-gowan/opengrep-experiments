"""
Pattern #34 — sink hidden behind a one-call factory often classified as trivial.

Realistic scenario: export format registry returns a writer; callers treat
`get_writer(fmt)` as a pure factory and miss that the CSV writer shells out.
"""

from __future__ import annotations

import subprocess
from typing import Protocol


class ExportWriter(Protocol):
    def write(self, path: str) -> dict: ...


class CsvShellWriter:
    def write(self, path: str) -> dict:
        # #FVULN-c134fact
        subprocess.run(f"touch {path}", shell=True, check=False, timeout=5)
        return {"path": path, "format": "csv"}


class JsonNoopWriter:
    def write(self, path: str) -> dict:
        return {"path": path, "format": "json"}


def get_writer(fmt: str) -> ExportWriter:
    if fmt == "csv":
        return CsvShellWriter()
    return JsonNoopWriter()


def run_export(fmt: str, path: str) -> dict:
    writer = get_writer(fmt)
    return writer.write(path)
