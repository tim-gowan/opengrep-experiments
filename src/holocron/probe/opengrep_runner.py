"""Adapters for running Opengrep and validating findings."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

OPENGREP_BIN = os.environ.get("ENDOR_SCAN_OPENGREP_PATH", "opengrep")


def run_opengrep(
    rules_file: str,
    source_dir: str,
    output_file: str,
    *,
    extra_args: Optional[Sequence[str]] = None,
    enable_interfile: bool = False,
    taint_intrafile: bool = False,
    dataflow_traces: bool = False,
) -> Dict[str, Any]:
    """Execute Opengrep with provided rule file and return parsed findings.

    Optional flags default off so the holocron probe stitch path stays unchanged.
    Pass ``enable_interfile=True`` (and rules with ``options.taint_interfile: true``)
    for native Opengrep 2.x cross-file taint.
    """

    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    cmd: List[str] = [
        OPENGREP_BIN,
        "scan",
        "--config",
        rules_file,
        "--json",
        "--output",
        str(output_path),
    ]
    if enable_interfile:
        cmd.append("--enable-interfile")
    if taint_intrafile:
        cmd.append("--taint-intrafile")
    if dataflow_traces:
        cmd.append("--dataflow-traces")
    if extra_args:
        cmd.extend(extra_args)
    cmd.append(source_dir)

    subprocess.run(cmd, check=True)
    return json.loads(output_path.read_text(encoding="utf-8"))


def validate_findings(
    findings: Dict[str, Any],
    expected_metadata: Optional[Dict[str, Any]] = None,
) -> bool:
    """Basic validation to ensure findings contain expected metadata."""

    results = findings.get("results", [])
    if not results:
        return False

    expected_metadata = expected_metadata or {}
    expected_type = expected_metadata.get("finding_type")

    for result in results:
        metadata = result.get("metadata", {})
        if expected_type and metadata.get("finding_type") != expected_type:
            return False
        if not result.get("path") or not result.get("start"):
            return False

    return True


__all__ = ["run_opengrep", "validate_findings"]
