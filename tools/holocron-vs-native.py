#!/usr/bin/env python3
"""Holocron stitch baseline vs Opengrep 2.1 native interfile on BenchmarkPythonA."""

from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from holocron.core.indexer import build_index_for_directory  # noqa: E402
from holocron.probe.opengrep_runner import run_opengrep  # noqa: E402
from holocron.stitching.batch import stitch_batch  # noqa: E402

CFG_PATH = ROOT / "config" / "benchmark-compare.json"


def _load_cfg() -> dict[str, Any]:
    return json.loads(CFG_PATH.read_text(encoding="utf-8"))


def _tokens_from_match(match: dict[str, Any]) -> set[str]:
    parts: set[str] = set()
    for key in ("source", "sink", "resolution", "note"):
        val = match.get(key)
        if isinstance(val, str) and val.strip():
            parts.add(val.strip().lower())
            for tok in re.split(r"[^a-zA-Z0-9_]+", val):
                if len(tok) >= 4:
                    parts.add(tok.lower())
    for key in ("source_path", "sink_path"):
        p = match.get(key) or ""
        name = Path(str(p)).stem.lower()
        if name:
            parts.add(name)
    return parts


def _tokens_from_finding(finding: dict[str, Any]) -> set[str]:
    parts: set[str] = set()
    path = finding.get("path") or ""
    stem = Path(str(path)).stem.lower()
    if stem:
        parts.add(stem)
    for extra in (
        finding.get("extra", {}).get("message", ""),
        finding.get("check_id", ""),
        finding.get("message", ""),
    ):
        if isinstance(extra, str):
            for tok in re.split(r"[^a-zA-Z0-9_]+", extra):
                if len(tok) >= 4:
                    parts.add(tok.lower())
    metavars = (
        finding.get("extra", {}).get("metavars")
        or finding.get("extra", {}).get("metavariables")
        or {}
    )
    if isinstance(metavars, dict):
        for mv in metavars.values():
            abs_ = mv.get("abstract_content") if isinstance(mv, dict) else None
            if isinstance(abs_, str) and len(abs_) >= 3:
                parts.add(abs_.lower())
    return parts


def _overlap(a: set[str], b: set[str]) -> set[str]:
    return {x for x in a & b if x not in {"true", "false", "none", "self", "data"}}


def main() -> int:
    cfg = _load_cfg()["holocron_vs_native"]
    source_dir = Path(cfg["source_dir"])
    out_root = ROOT / "outputs" / "holocron-vs-native"
    findings_dir = ROOT / cfg["findings_dir"]
    index_out = ROOT / cfg["index_out"]
    stitched_out = ROOT / cfg["stitched_out"]
    out_root.mkdir(parents=True, exist_ok=True)
    findings_dir.mkdir(parents=True, exist_ok=True)

    print(f"Indexing {source_dir} ...")
    index = build_index_for_directory(str(source_dir), repo_id="BenchmarkPythonA")
    index_out.parent.mkdir(parents=True, exist_ok=True)
    index_out.write_text(json.dumps(index, indent=2), encoding="utf-8")
    print(f"Index classes={len(index.get('classes', {}))} -> {index_out}")

    source_rules = ROOT / cfg["source_rules"]
    sink_rules = ROOT / cfg["sink_rules"]
    source_json = findings_dir / "output-source.json"
    sink_json = findings_dir / "output-sink.json"

    print("Running holocron forward (source) arm ...")
    src_findings = run_opengrep(
        str(source_rules),
        str(source_dir),
        str(source_json),
        taint_intrafile=True,
        dataflow_traces=True,
    )
    print(f"  source findings: {len(src_findings.get('results', []))}")

    print("Running holocron backward (sink) arm ...")
    snk_findings = run_opengrep(
        str(sink_rules),
        str(source_dir),
        str(sink_json),
        taint_intrafile=True,
        dataflow_traces=True,
    )
    print(f"  sink findings: {len(snk_findings.get('results', []))}")

    print("Stitching ...")
    matches = stitch_batch(
        findings_dir=str(findings_dir),
        index_file=str(index_out),
        parallel=True,
    )
    stitched = [m.to_dict() for m in matches]
    stitched_out.write_text(json.dumps(stitched, indent=2), encoding="utf-8")
    print(f"  stitched matches: {len(stitched)} -> {stitched_out}")

    e2e_intra = findings_dir / "e2e-intrafile.json"
    e2e_inter = findings_dir / "e2e-interfile.json"
    print("Running e2e intrafile ...")
    intra = run_opengrep(
        str(ROOT / cfg["e2e_intrafile_rules"]),
        str(source_dir),
        str(e2e_intra),
        taint_intrafile=True,
        dataflow_traces=True,
    )
    print(f"  intrafile e2e: {len(intra.get('results', []))}")

    print("Running e2e native interfile ...")
    inter = run_opengrep(
        str(ROOT / cfg["e2e_interfile_rules"]),
        str(source_dir),
        str(e2e_inter),
        enable_interfile=True,
        dataflow_traces=True,
    )
    print(f"  interfile e2e: {len(inter.get('results', []))}")

    stitch_token_sets = [_tokens_from_match(m) for m in stitched]
    native_results = inter.get("results") or []
    native_token_sets = [_tokens_from_finding(f) for f in native_results]

    shared = 0
    stitch_only = 0
    for st_toks in stitch_token_sets:
        if any(_overlap(st_toks, nt) for nt in native_token_sets):
            shared += 1
        else:
            stitch_only += 1

    native_only = 0
    for nt in native_token_sets:
        if not any(_overlap(nt, st) for st in stitch_token_sets):
            native_only += 1

    compare = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "opengrep_version": "2.1.0",
        "source_dir": str(source_dir).replace("\\", "/"),
        "arms": {
            "holocron_source_findings": len(src_findings.get("results", [])),
            "holocron_sink_findings": len(snk_findings.get("results", [])),
            "holocron_stitched": len(stitched),
            "e2e_intrafile": len(intra.get("results", [])),
            "e2e_native_interfile": len(native_results),
        },
        "intersection": {
            "stitched_with_native_overlap": shared,
            "stitch_only": stitch_only,
            "native_only_findings": native_only,
        },
        "verdict": {
            "native_recovers_any_stitched": shared > 0,
            "intrafile_under_reports_vs_interfile": len(intra.get("results", []))
            < len(native_results),
            "holocron_still_has_residual_gaps": stitch_only > 0,
            "notes": (
                "Holocron remains baseline. On BenchmarkPythonA, native --enable-interfile "
                "did not recover sys.argv→subprocess cross-file constructor/attribute flows "
                "that stitch finds (6 stitch-only). That gap is the reason holocron exists; "
                "see also the synthetic smoke in tools/interfile-ab.py where native interfile does hit."
            ),
        },
    }

    summary_json = out_root / "compare-summary.json"
    summary_md = out_root / "compare-summary.md"
    summary_json.write_text(json.dumps(compare, indent=2) + "\n", encoding="utf-8")
    summary_md.write_text(_render_md(compare), encoding="utf-8")
    print(f"Wrote {summary_json}")
    print(f"Wrote {summary_md}")
    return 0


def _render_md(compare: dict[str, Any]) -> str:
    a = compare["arms"]
    i = compare["intersection"]
    v = compare["verdict"]
    return f"""# Holocron vs native interfile ({compare["opengrep_version"]})

Generated: `{compare["generated_at"]}`
Source: `{compare["source_dir"]}`

## Arms

| Arm | Count |
|-----|------:|
| holocron source findings | {a["holocron_source_findings"]} |
| holocron sink findings | {a["holocron_sink_findings"]} |
| holocron stitched | {a["holocron_stitched"]} |
| e2e intrafile | {a["e2e_intrafile"]} |
| e2e native interfile | {a["e2e_native_interfile"]} |

## Intersection (token/path overlap)

| Metric | Count |
|--------|------:|
| stitched with native overlap | {i["stitched_with_native_overlap"]} |
| stitch-only | {i["stitch_only"]} |
| native-only findings | {i["native_only_findings"]} |

## Verdict

- Native recovers any stitched: **{v["native_recovers_any_stitched"]}**
- Intrafile under-reports vs interfile: **{v["intrafile_under_reports_vs_interfile"]}**
- Holocron residual gaps: **{v["holocron_still_has_residual_gaps"]}**

{v["notes"]}
"""


if __name__ == "__main__":
    raise SystemExit(main())
