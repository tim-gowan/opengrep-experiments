#!/usr/bin/env python3
"""Run Opengrep 2.x intrafile vs native-interfile vs holocron-boundary A/B smoke.

Emits JSON under outputs/interfile-ab/ and a compare summary JSON + markdown.
Holocron stitching remains the baseline; this does not replace it.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from holocron.probe.opengrep_runner import run_opengrep  # noqa: E402

FIXTURE = ROOT / "src" / "interfile-smoke" / "app"
RULES = ROOT / "src" / "interfile-smoke" / "rules"
OUT = ROOT / "outputs" / "interfile-ab"


def _opengrep_version() -> str:
    try:
        proc = subprocess.run(
            ["opengrep", "--version"],
            check=True,
            capture_output=True,
            text=True,
        )
        return (proc.stdout or proc.stderr or "").strip()
    except Exception as exc:  # noqa: BLE001
        return f"unavailable: {exc}"


def _summarize(label: str, findings: Dict[str, Any], flags: List[str]) -> Dict[str, Any]:
    results = findings.get("results") or []
    paths = sorted({r.get("path", "") for r in results})
    rule_ids = sorted({r.get("check_id", "") for r in results})
    return {
        "label": label,
        "flags": flags,
        "finding_count": len(results),
        "cross_file_tp": len(results) > 0,
        "paths": paths,
        "rule_ids": rule_ids,
    }


def _run_arm(
    name: str,
    rules_file: Path,
    output_file: Path,
    *,
    enable_interfile: bool = False,
    taint_intrafile: bool = False,
    dataflow_traces: bool = True,
) -> Dict[str, Any]:
    flags: List[str] = []
    if enable_interfile:
        flags.append("--enable-interfile")
    if taint_intrafile:
        flags.append("--taint-intrafile")
    if dataflow_traces:
        flags.append("--dataflow-traces")

    print(f"[{name}] rules={rules_file.name} flags={flags}")
    findings = run_opengrep(
        str(rules_file),
        str(FIXTURE),
        str(output_file),
        enable_interfile=enable_interfile,
        taint_intrafile=taint_intrafile,
        dataflow_traces=dataflow_traces,
    )
    summary = _summarize(name, findings, flags)
    print(f"[{name}] findings={summary['finding_count']} cross_file_tp={summary['cross_file_tp']}")
    return {"summary": summary, "findings": findings}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    version = _opengrep_version()
    print(f"opengrep version: {version}")

    arms = {
        "intrafile_only": _run_arm(
            "intrafile_only",
            RULES / "e2e-intrafile.yml",
            OUT / "intrafile-only.json",
            taint_intrafile=True,
        ),
        "native_interfile": _run_arm(
            "native_interfile",
            RULES / "e2e-interfile.yml",
            OUT / "native-interfile.json",
            enable_interfile=True,
        ),
        "holocron_forward": _run_arm(
            "holocron_forward",
            RULES / "holocron-forward.yml",
            OUT / "holocron-forward.json",
            taint_intrafile=True,
        ),
        "holocron_backward": _run_arm(
            "holocron_backward",
            RULES / "holocron-backward.yml",
            OUT / "holocron-backward.json",
            taint_intrafile=True,
        ),
    }

    fwd = arms["holocron_forward"]["summary"]["finding_count"]
    bwd = arms["holocron_backward"]["summary"]["finding_count"]
    holocron_note = (
        "Both forward and backward boundary findings present — "
        "stitch baseline can intersect at Helper.process."
        if fwd > 0 and bwd > 0
        else "Incomplete holocron boundary coverage on this synthetic fixture; "
        "use src/benchmark + holocron probe for full stitch validation."
    )

    compare = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "opengrep_version": version,
        "fixture": str(FIXTURE.relative_to(ROOT)).replace("\\", "/"),
        "arms": {k: v["summary"] for k, v in arms.items()},
        "verdict": {
            "native_interfile_finds_cross_file_tp": arms["native_interfile"]["summary"][
                "cross_file_tp"
            ],
            "intrafile_only_misses_or_under_reports": (
                arms["intrafile_only"]["summary"]["finding_count"]
                < arms["native_interfile"]["summary"]["finding_count"]
            )
            or (
                not arms["intrafile_only"]["summary"]["cross_file_tp"]
                and arms["native_interfile"]["summary"]["cross_file_tp"]
            ),
            "holocron_boundary_baseline": holocron_note,
        },
        "gaps": [],
    }

    if not compare["verdict"]["native_interfile_finds_cross_file_tp"]:
        compare["gaps"].append(
            "Native --enable-interfile did not report the expected cross-file TP."
        )
    if arms["intrafile_only"]["summary"]["cross_file_tp"]:
        compare["gaps"].append(
            "Intrafile-only arm reported findings; expected miss on cross-file hop "
            "(may indicate same-file collapse or unexpected resolution)."
        )

    summary_path = OUT / "compare-summary.json"
    summary_path.write_text(json.dumps(compare, indent=2) + "\n", encoding="utf-8")

    md_path = OUT / "compare-summary.md"
    md_path.write_text(_render_markdown(compare), encoding="utf-8")

    # Durable, committed note (outputs/ is gitignored)
    docs_note = ROOT / "docs" / "INTERFILE_AB.md"
    docs_note.write_text(_render_docs(compare), encoding="utf-8")

    print(f"Wrote {summary_path.relative_to(ROOT)}")
    print(f"Wrote {md_path.relative_to(ROOT)}")
    print(f"Updated {docs_note.relative_to(ROOT)}")
    return 0 if compare["verdict"]["native_interfile_finds_cross_file_tp"] else 1


def _render_markdown(compare: Dict[str, Any]) -> str:
    arms = compare["arms"]
    lines = [
        f"# Interfile A/B summary ({compare['opengrep_version']})",
        "",
        f"Generated: `{compare['generated_at']}`",
        f"Fixture: `{compare['fixture']}`",
        "",
        "| Arm | Flags | Findings | Cross-file TP |",
        "|-----|-------|----------|---------------|",
    ]
    for key in ("intrafile_only", "native_interfile", "holocron_forward", "holocron_backward"):
        a = arms[key]
        flags = " ".join(a["flags"]) or "(none)"
        lines.append(
            f"| `{key}` | `{flags}` | {a['finding_count']} | {a['cross_file_tp']} |"
        )
    lines.extend(
        [
            "",
            "## Verdict",
            f"- Native interfile finds TP: **{compare['verdict']['native_interfile_finds_cross_file_tp']}**",
            f"- Intrafile under-reports vs native: **{compare['verdict']['intrafile_only_misses_or_under_reports']}**",
            f"- Holocron: {compare['verdict']['holocron_boundary_baseline']}",
            "",
        ]
    )
    if compare["gaps"]:
        lines.append("## Gaps")
        for g in compare["gaps"]:
            lines.append(f"- {g}")
        lines.append("")
    return "\n".join(lines)


def _render_docs(compare: Dict[str, Any]) -> str:
    """Committed capability note; embeds latest local run summary when available."""
    return f"""# Opengrep 2.x native interfile A/B

Engine pin: **Opengrep v2.1.0**. Holocron stitching remains the baseline; this smoke measures what native `--enable-interfile` already catches on a multi-file Python fixture.

## How to run

```bash
uv run python tools/interfile-ab.py
```

Artifacts (gitignored): `outputs/interfile-ab/`.

## Fixture

`src/interfile-smoke/app/`:

1. `source_flow.py` — `source(...)` then `Helper().process(...)` (forward boundary)
2. `helper.py` — `Helper.process` → `sink(...)` (backward boundary + e2e sink)
3. `main.py` — entry that calls `start(...)`

Rules under `src/interfile-smoke/rules/`:

| Rule | Purpose |
|------|---------|
| `e2e-intrafile.yml` | Same patterns, `taint_intrafile` only — expect miss on cross-file hop |
| `e2e-interfile.yml` | `taint_interfile: true` + CLI `--enable-interfile` — expect TP |
| `holocron-forward.yml` / `holocron-backward.yml` | Boundary findings for stitch-style A/B at `Helper.process` |

## Latest local run

- Opengrep: `{compare["opengrep_version"]}`
- Native interfile TP: **{compare["verdict"]["native_interfile_finds_cross_file_tp"]}**
- Intrafile under-reports vs native: **{compare["verdict"]["intrafile_only_misses_or_under_reports"]}**
- Holocron note: {compare["verdict"]["holocron_boundary_baseline"]}

| Arm | Findings |
|-----|----------|
| intrafile_only | {compare["arms"]["intrafile_only"]["finding_count"]} |
| native_interfile | {compare["arms"]["native_interfile"]["finding_count"]} |
| holocron_forward | {compare["arms"]["holocron_forward"]["finding_count"]} |
| holocron_backward | {compare["arms"]["holocron_backward"]["finding_count"]} |

## Flags (Opengrep 2.1)

- Intrafile: `opengrep scan --taint-intrafile --config <rule> <target>`
- Native interfile: `opengrep scan --enable-interfile --config <rule> <target>` with `options.taint_interfile: true` on the rule (AND of flag + option)
- Interfile implies intrafile behaviour for those rules

## Out of scope

- Replacing holocron as the primary stitch path
- Mass-enabling `taint_interfile` across `.opengrep-rules/` / `packs/nontaint/`
"""


if __name__ == "__main__":
    raise SystemExit(main())
