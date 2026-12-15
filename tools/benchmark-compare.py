#!/usr/bin/env python3
"""Opengrep 2.1 (intrafile + interfile) vs Snyk on BenchmarkJava and juice-shop."""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
CFG_DEFAULT = ROOT / "config" / "benchmark-compare.json"
TEST_NAME_RE = re.compile(r"(BenchmarkTest\d+)", re.IGNORECASE)
CWE_RE = re.compile(r"CWE[-\s]?(\d+)", re.IGNORECASE)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_cfg(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def run_cmd(
    cmd: list[str],
    *,
    env: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    print(">", " ".join(cmd))
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=merged,
        text=True,
        capture_output=True,
    )


def resolve_pack_path(pack: str, rules_root: Path) -> Path:
    """Resolve upstream packs under semgrep_rules_root; `packs/...` from repo root."""
    normalized = pack.replace("\\", "/")
    if normalized.startswith("packs/"):
        return ROOT / normalized
    candidate = Path(pack)
    if candidate.is_absolute():
        return candidate
    return rules_root / pack


def overlay_taint_interfile(
    rules_root: Path, dst_root: Path, packs: list[str]
) -> Path:
    """Copy selected packs and set options.taint_interfile: true on mode: taint rules."""
    if dst_root.exists():
        shutil.rmtree(dst_root)
    dst_root.mkdir(parents=True, exist_ok=True)
    copied = 0
    patched = 0
    for pack in packs:
        src_pack = resolve_pack_path(pack, rules_root)
        if not src_pack.exists():
            print(f"WARN: missing pack {src_pack}")
            continue
        for src in src_pack.rglob("*"):
            if not src.is_file():
                continue
            rel = src.relative_to(src_pack)
            dst = dst_root / pack / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.suffix.lower() not in {".yml", ".yaml"}:
                shutil.copy2(src, dst)
                continue
            text = src.read_text(encoding="utf-8", errors="replace")
            new_text, changed = _inject_taint_interfile(text)
            dst.write_text(new_text, encoding="utf-8")
            copied += 1
            if changed:
                patched += 1
    print(f"Derived rules: copied={copied} patched_taint_interfile={patched} -> {dst_root}")
    return dst_root


def _inject_taint_interfile(text: str) -> tuple[str, bool]:
    """Ensure each `mode: taint` rule has options.taint_interfile: true (valid YAML)."""
    if not re.search(r"(?m)^\s*mode:\s*taint\s*$", text):
        return text, False
    if re.search(r"(?m)^\s*taint_interfile\s*:\s*true\s*$", text):
        return text, False

    lines = text.splitlines(keepends=True)
    # Split into rule chunks on "  - id:" / "- id:" at rule list depth.
    rule_starts = [
        i for i, ln in enumerate(lines) if re.match(r"^(\s*)- id:\s*", ln)
    ]
    if not rule_starts:
        return text, False

    changed = False
    out: list[str] = []
    for idx, start in enumerate(rule_starts):
        end = rule_starts[idx + 1] if idx + 1 < len(rule_starts) else len(lines)
        # preamble before first rule
        if idx == 0:
            out.extend(lines[:start])
        chunk = lines[start:end]
        new_chunk, did = _inject_taint_interfile_rule(chunk)
        out.extend(new_chunk)
        changed = changed or did
    return "".join(out), changed


def _inject_taint_interfile_rule(chunk: list[str]) -> tuple[list[str], bool]:
    body = "".join(chunk)
    if not re.search(r"(?m)^\s*mode:\s*taint\s*$", body):
        return chunk, False
    # Already interfile-capable (alias or explicit). Do not set both.
    if re.search(r"(?m)^\s*(taint_interfile|interfile)\s*:\s*true\s*$", body):
        return chunk, False

    # Prefer existing options: block (often appears before mode).
    for i, ln in enumerate(chunk):
        m = re.match(r"^(\s*)options:\s*$", ln)
        if not m:
            continue
        indent = m.group(1)
        insert = f"{indent}  taint_interfile: true\n"
        return chunk[: i + 1] + [insert] + chunk[i + 1 :], True

    # No options block — add sibling after mode: taint.
    for i, ln in enumerate(chunk):
        m = re.match(r"^(\s*)mode:\s*taint\s*$", ln)
        if not m:
            continue
        indent = m.group(1)
        insert = [
            f"{indent}options:\n",
            f"{indent}  taint_interfile: true\n",
        ]
        return chunk[: i + 1] + insert + chunk[i + 1 :], True
    return chunk, False


def opengrep_scan(
    *,
    rules: Path,
    target: Path,
    out_sarif: Path,
    enable_interfile: bool,
    taint_intrafile: bool,
) -> dict[str, Any]:
    out_sarif.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        os.environ.get("ENDOR_SCAN_OPENGREP_PATH", "opengrep"),
        "scan",
        "--config",
        str(rules),
        "--sarif",
        "--sarif-output",
        str(out_sarif),
        "--dataflow-traces",
        "--quiet",
    ]
    if enable_interfile:
        cmd.append("--enable-interfile")
    if taint_intrafile:
        cmd.append("--taint-intrafile")
    cmd.append(str(target))
    proc = run_cmd(cmd)
    ok = out_sarif.exists() and out_sarif.stat().st_size > 0
    return {
        "ok": ok,
        "returncode": proc.returncode,
        "stderr_tail": (proc.stderr or proc.stdout or "")[-2000:],
        "sarif": str(out_sarif) if ok else None,
    }


def snyk_scan(*, target: Path, out_sarif: Path) -> dict[str, Any]:
    token = os.environ.get("SNYK_TOKEN", "")
    if not token:
        # Reuse existing SARIF if present
        return {"ok": False, "error": "SNYK_TOKEN not set", "sarif": None}
    out_sarif.parent.mkdir(parents=True, exist_ok=True)
    snyk_bin = shutil.which("snyk") or r"G:\Tools\snyk\snyk.exe"
    proc = run_cmd(
        [snyk_bin, "code", "test", f"--sarif-file-output={out_sarif}", str(target)],
        env={"SNYK_TOKEN": token},
    )
    ok = out_sarif.exists() and out_sarif.stat().st_size > 0
    return {
        "ok": ok,
        "returncode": proc.returncode,
        "stderr_tail": (proc.stderr or proc.stdout or "")[-2000:],
        "sarif": str(out_sarif) if ok else None,
    }


def load_sarif_results(path: Path) -> list[dict[str, Any]]:
    if not path or not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    results: list[dict[str, Any]] = []
    for run in data.get("runs") or []:
        rules_by_id = {}
        for rule in (run.get("tool", {}).get("driver", {}).get("rules") or []):
            rules_by_id[rule.get("id")] = rule
        for res in run.get("results") or []:
            loc = (res.get("locations") or [{}])[0]
            phys = loc.get("physicalLocation", {})
            artifact = phys.get("artifactLocation", {}).get("uri", "")
            region = phys.get("region", {})
            rule_id = res.get("ruleId")
            rule = rules_by_id.get(rule_id, {})
            props = rule.get("properties") or {}
            cwes = _extract_cwes(props, res, rule)
            results.append(
                {
                    "rule_id": rule_id,
                    "path": artifact.replace("\\", "/"),
                    "line": region.get("startLine"),
                    "cwes": cwes,
                    "message": (res.get("message") or {}).get("text", ""),
                    "test_name": _test_name_from_path(artifact),
                }
            )
    return results


def _extract_cwes(props: dict, res: dict, rule: dict) -> list[str]:
    found: list[str] = []
    for blob in (
        props.get("cwe"),
        props.get("cweId"),
        props.get("tags"),
        rule.get("name"),
        (res.get("message") or {}).get("text"),
    ):
        if blob is None:
            continue
        if isinstance(blob, list):
            text = " ".join(str(x) for x in blob)
        else:
            text = str(blob)
        for m in CWE_RE.finditer(text):
            found.append(f"CWE-{m.group(1)}")
    # dedupe preserve order
    seen: set[str] = set()
    out: list[str] = []
    for c in found:
        if c not in seen:
            seen.add(c)
            out.append(c)
    return out


def _test_name_from_path(path: str) -> str | None:
    m = TEST_NAME_RE.search(path.replace("\\", "/"))
    return m.group(1) if m else None


def parse_expectedresults(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        # Skip comment header lines
        lines = [ln for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    reader = csv.reader(lines)
    for cols in reader:
        if len(cols) < 4:
            continue
        test, category, real, cwe = cols[0].strip(), cols[1].strip(), cols[2].strip(), cols[3].strip()
        rows.append(
            {
                "test": test,
                "category": category,
                "real": real.lower() == "true",
                "cwe": f"CWE-{cwe}" if cwe.isdigit() else cwe,
            }
        )
    return rows


def score_expected(
    expected: list[dict[str, Any]], findings: list[dict[str, Any]]
) -> dict[str, Any]:
    hit_tests = {f["test_name"] for f in findings if f.get("test_name")}
    tp = fn = tn_like = fp_like = 0
    by_cat: dict[str, dict[str, int]] = defaultdict(lambda: Counter())  # type: ignore[assignment]
    details_fn: list[str] = []
    for row in expected:
        cat = row["category"]
        identified = row["test"] in hit_tests
        if row["real"] and identified:
            tp += 1
            by_cat[cat]["tp"] += 1
        elif row["real"] and not identified:
            fn += 1
            by_cat[cat]["fn"] += 1
            if len(details_fn) < 25:
                details_fn.append(row["test"])
        elif (not row["real"]) and identified:
            fp_like += 1
            by_cat[cat]["fp_like"] += 1
        else:
            tn_like += 1
            by_cat[cat]["tn_like"] += 1
    precision = (tp / (tp + fp_like)) if (tp + fp_like) else None
    recall = (tp / (tp + fn)) if (tp + fn) else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = 2 * precision * recall / (precision + recall)
    else:
        f1 = None
    return {
        "tp": tp,
        "fn": fn,
        "fp_like": fp_like,
        "tn_like": tn_like,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "tests_with_findings": len(hit_tests),
        "finding_count": len(findings),
        "by_category": {k: dict(v) for k, v in sorted(by_cat.items())},
        "sample_fn": details_fn,
    }


def _norm_path(path: str) -> str:
    p = (path or "").replace("\\", "/").lower()
    # Drop file:// and drive prefixes; keep from src/ or last 4 segments.
    if "://" in p:
        p = p.split("://", 1)[-1]
    for marker in ("/src/", "src/"):
        idx = p.find(marker)
        if idx >= 0:
            return p[idx:].lstrip("/")
    parts = [x for x in p.split("/") if x]
    return "/".join(parts[-4:]) if parts else p


def overlap_report(
    a: list[dict[str, Any]], b: list[dict[str, Any]], a_name: str, b_name: str
) -> dict[str, Any]:
    def keys(items: Iterable[dict[str, Any]]) -> set[tuple[str, str]]:
        out: set[tuple[str, str]] = set()
        for it in items:
            path = _norm_path(it.get("path") or "")
            cwes = it.get("cwes") or []
            if cwes:
                for cwe in cwes:
                    out.add((path, cwe))
            else:
                # Path-only key when CWE missing (still useful for tool overlap)
                out.add((path, "*"))
            test = it.get("test_name")
            if test:
                out.add((f"test:{test.lower()}", (cwes[0] if cwes else "*")))
        return out

    ka, kb = keys(a), keys(b)
    inter = ka & kb
    return {
        f"{a_name}_keys": len(ka),
        f"{b_name}_keys": len(kb),
        "intersection": len(inter),
        f"only_{a_name}": len(ka - kb),
        f"only_{b_name}": len(kb - ka),
        "jaccard": (len(inter) / len(ka | kb)) if (ka or kb) else None,
    }


def path_cwe_counter(findings: list[dict[str, Any]]) -> dict[str, int]:
    c = Counter()
    for f in findings:
        for cwe in f.get("cwes") or ["unknown"]:
            c[cwe] += 1
    return dict(c.most_common(20))


def interfile_only_paths(
    intra: list[dict[str, Any]], inter: list[dict[str, Any]]
) -> list[str]:
    intra_paths = {(f.get("path") or "").lower() for f in intra}
    only = sorted(
        {
            (f.get("path") or "")
            for f in inter
            if (f.get("path") or "").lower() not in intra_paths
        }
    )
    return only[:50]


def process_target(
    target: dict[str, Any],
    cfg: dict[str, Any],
    *,
    skip_snyk: bool,
    reuse_snyk: Path | None,
) -> dict[str, Any]:
    name = target["name"]
    repo = Path(target["path"])
    scan_paths = target.get("scan_paths") or []
    scan_target = repo / scan_paths[0] if scan_paths else repo
    rules_root = Path(cfg["semgrep_rules_root"])
    out_root = ROOT / cfg["output_root"] / name
    out_root.mkdir(parents=True, exist_ok=True)

    packs = target["rule_packs"]
    # Intrafile: pristine packs via multiple --config is awkward; use a combined dir of copies
    pristine_combined = ROOT / cfg["derived_rules_root"] / f"{name}-pristine"
    if pristine_combined.exists():
        shutil.rmtree(pristine_combined)
    pristine_combined.mkdir(parents=True, exist_ok=True)
    for pack in packs:
        src = resolve_pack_path(pack, rules_root)
        if not src.exists():
            print(f"WARN: missing pack {src}")
            continue
        dst = pristine_combined / pack
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(src, dst)

    derived = overlay_taint_interfile(
        rules_root,
        ROOT / cfg["derived_rules_root"] / f"{name}-interfile",
        packs,
    )

    arms: dict[str, Any] = {}
    intra_sarif = out_root / "opengrep_intrafile" / "opengrep.sarif"
    print(f"\n=== {name}: opengrep intrafile ===")
    arms["opengrep_intrafile"] = opengrep_scan(
        rules=pristine_combined,
        target=scan_target,
        out_sarif=intra_sarif,
        enable_interfile=False,
        taint_intrafile=True,
    )

    inter_sarif = out_root / "opengrep_interfile" / "opengrep.sarif"
    print(f"\n=== {name}: opengrep interfile ===")
    arms["opengrep_interfile"] = opengrep_scan(
        rules=derived,
        target=scan_target,
        out_sarif=inter_sarif,
        enable_interfile=True,
        taint_intrafile=False,
    )

    snyk_sarif = out_root / "snyk" / "snyk.sarif"
    print(f"\n=== {name}: snyk ===")
    if skip_snyk and reuse_snyk and reuse_snyk.exists():
        snyk_sarif.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(reuse_snyk, snyk_sarif)
        arms["snyk"] = {"ok": True, "sarif": str(snyk_sarif), "reused": str(reuse_snyk)}
    elif skip_snyk:
        arms["snyk"] = {"ok": False, "error": "skipped"}
    else:
        arms["snyk"] = snyk_scan(target=scan_target, out_sarif=snyk_sarif)

    intra_f = load_sarif_results(intra_sarif) if arms["opengrep_intrafile"].get("ok") else []
    inter_f = load_sarif_results(inter_sarif) if arms["opengrep_interfile"].get("ok") else []
    snyk_f = load_sarif_results(snyk_sarif) if arms["snyk"].get("ok") else []

    summary: dict[str, Any] = {
        "name": name,
        "repo": str(repo).replace("\\", "/"),
        "head": _git_head(repo),
        "scan_target": str(scan_target).replace("\\", "/"),
        "rule_packs": packs,
        "arms": {
            "opengrep_intrafile": {
                **arms["opengrep_intrafile"],
                "finding_count": len(intra_f),
                "top_cwes": path_cwe_counter(intra_f),
            },
            "opengrep_interfile": {
                **arms["opengrep_interfile"],
                "finding_count": len(inter_f),
                "top_cwes": path_cwe_counter(inter_f),
                "paths_only_in_interfile": interfile_only_paths(intra_f, inter_f),
            },
            "snyk": {
                **arms["snyk"],
                "finding_count": len(snyk_f),
                "top_cwes": path_cwe_counter(snyk_f),
            },
        },
        "overlap": {
            "intrafile_vs_snyk": overlap_report(intra_f, snyk_f, "intrafile", "snyk"),
            "interfile_vs_snyk": overlap_report(inter_f, snyk_f, "interfile", "snyk"),
            "intrafile_vs_interfile": overlap_report(
                intra_f, inter_f, "intrafile", "interfile"
            ),
        },
    }

    exp_path = target.get("expectedresults")
    if exp_path:
        expected = parse_expectedresults(Path(exp_path))
        summary["expectedresults"] = {
            "path": str(exp_path).replace("\\", "/"),
            "rows": len(expected),
            "opengrep_intrafile": score_expected(expected, intra_f),
            "opengrep_interfile": score_expected(expected, inter_f),
            "snyk": score_expected(expected, snyk_f),
        }

    (out_root / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    (out_root / "summary.md").write_text(_render_target_md(summary), encoding="utf-8")
    return summary


def _git_head(repo: Path) -> str:
    try:
        proc = run_cmd(["git", "rev-parse", "HEAD"], cwd=repo)
        return (proc.stdout or "").strip()
    except Exception:
        return "unknown"


def rescore_target(target: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """Rebuild summary/metrics from existing per-arm SARIF without rescanning."""
    name = target["name"]
    repo = Path(target["path"])
    out_root = ROOT / cfg["output_root"] / name
    intra_sarif = out_root / "opengrep_intrafile" / "opengrep.sarif"
    inter_sarif = out_root / "opengrep_interfile" / "opengrep.sarif"
    snyk_sarif = out_root / "snyk" / "snyk.sarif"

    intra_f = load_sarif_results(intra_sarif) if intra_sarif.exists() else []
    inter_f = load_sarif_results(inter_sarif) if inter_sarif.exists() else []
    snyk_f = load_sarif_results(snyk_sarif) if snyk_sarif.exists() else []

    scan_paths = target.get("scan_paths") or []
    scan_target = repo / scan_paths[0] if scan_paths else repo
    summary: dict[str, Any] = {
        "name": name,
        "repo": str(repo).replace("\\", "/"),
        "head": _git_head(repo),
        "scan_target": str(scan_target).replace("\\", "/"),
        "rule_packs": target.get("rule_packs", []),
        "arms": {
            "opengrep_intrafile": {
                "ok": intra_sarif.exists(),
                "sarif": str(intra_sarif) if intra_sarif.exists() else None,
                "finding_count": len(intra_f),
                "top_cwes": path_cwe_counter(intra_f),
            },
            "opengrep_interfile": {
                "ok": inter_sarif.exists(),
                "sarif": str(inter_sarif) if inter_sarif.exists() else None,
                "finding_count": len(inter_f),
                "top_cwes": path_cwe_counter(inter_f),
                "paths_only_in_interfile": interfile_only_paths(intra_f, inter_f),
            },
            "snyk": {
                "ok": snyk_sarif.exists(),
                "sarif": str(snyk_sarif) if snyk_sarif.exists() else None,
                "finding_count": len(snyk_f),
                "top_cwes": path_cwe_counter(snyk_f),
            },
        },
        "overlap": {
            "intrafile_vs_snyk": overlap_report(intra_f, snyk_f, "intrafile", "snyk"),
            "interfile_vs_snyk": overlap_report(inter_f, snyk_f, "interfile", "snyk"),
            "intrafile_vs_interfile": overlap_report(
                intra_f, inter_f, "intrafile", "interfile"
            ),
        },
    }
    exp_path = target.get("expectedresults")
    if exp_path:
        expected = parse_expectedresults(Path(exp_path))
        summary["expectedresults"] = {
            "path": str(exp_path).replace("\\", "/"),
            "rows": len(expected),
            "opengrep_intrafile": score_expected(expected, intra_f),
            "opengrep_interfile": score_expected(expected, inter_f),
            "snyk": score_expected(expected, snyk_f),
        }
    (out_root / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    (out_root / "summary.md").write_text(_render_target_md(summary), encoding="utf-8")
    return summary


def _render_target_md(summary: dict[str, Any]) -> str:
    name = summary["name"]
    lines = [
        f"# Benchmark compare: {name}",
        "",
        f"- Repo: `{summary['repo']}`",
        f"- HEAD: `{summary['head']}`",
        f"- Scan target: `{summary['scan_target']}`",
        f"- Packs: {', '.join(summary['rule_packs'])}",
        "",
        "## Finding counts",
        "",
        "| Arm | Findings | OK |",
        "|-----|---------:|:--:|",
    ]
    for arm, data in summary["arms"].items():
        lines.append(
            f"| `{arm}` | {data.get('finding_count', 0)} | {data.get('ok')} |"
        )
    if "expectedresults" in summary:
        lines.extend(["", "## Expectedresults (BenchmarkJava)", ""])
        lines.append("| Arm | TP | FN | FP-like | Precision | Recall | F1 |")
        lines.append("|-----|---:|---:|--------:|----------:|-------:|---:|")
        for arm in ("opengrep_intrafile", "opengrep_interfile", "snyk"):
            s = summary["expectedresults"][arm]
            lines.append(
                "| `{arm}` | {tp} | {fn} | {fp} | {p} | {r} | {f1} |".format(
                    arm=arm,
                    tp=s["tp"],
                    fn=s["fn"],
                    fp=s["fp_like"],
                    p=_fmt_metric(s.get("precision")),
                    r=_fmt_metric(s.get("recall")),
                    f1=_fmt_metric(s.get("f1")),
                )
            )
    lines.extend(["", "## Overlap (path+CWE keys)", ""])
    for k, v in summary["overlap"].items():
        lines.append(f"- **{k}**: intersection={v['intersection']} jaccard={v.get('jaccard')}")
    inter_only = summary["arms"]["opengrep_interfile"].get("paths_only_in_interfile") or []
    if inter_only:
        lines.extend(["", "## Paths only in interfile arm (sample)", ""])
        for p in inter_only[:20]:
            lines.append(f"- `{p}`")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=CFG_DEFAULT)
    parser.add_argument("--skip-snyk", action="store_true")
    parser.add_argument(
        "--reuse-snyk-dir",
        type=Path,
        default=ROOT / "work" / "sarif" / "local",
        help="Directory of prior <name>.sarif files to reuse when SNYK_TOKEN missing or --skip-snyk",
    )
    parser.add_argument("--only", action="append", default=[], help="Target name filter")
    parser.add_argument(
        "--rescore-only",
        action="store_true",
        help="Recompute summaries from existing SARIF (no new scans)",
    )
    args = parser.parse_args()

    cfg = load_cfg(args.config)
    out_root = ROOT / cfg["output_root"]
    out_root.mkdir(parents=True, exist_ok=True)

    if args.rescore_only:
        summaries = []
        for target in cfg["targets"]:
            if not target.get("enabled", True):
                continue
            if args.only and target["name"] not in args.only:
                continue
            summaries.append(rescore_target(target, cfg))
        rollup = {
            "generated_at": utc_now(),
            "opengrep_version": cfg.get("opengrep_version"),
            "targets": summaries,
            "mode": "rescore-only",
        }
        (out_root / "rollup.json").write_text(
            json.dumps(rollup, indent=2) + "\n", encoding="utf-8"
        )
        (out_root / "rollup.md").write_text(_render_rollup_md(rollup), encoding="utf-8")
        print(f"\nWrote {out_root / 'rollup.md'}")
        return 0

    # Prefer live Snyk when token present unless explicitly skipped
    skip_snyk = args.skip_snyk or not os.environ.get("SNYK_TOKEN")
    if skip_snyk:
        print("Snyk: will reuse prior SARIF if available (no SNYK_TOKEN or --skip-snyk)")

    summaries = []
    for target in cfg["targets"]:
        if not target.get("enabled", True):
            continue
        if args.only and target["name"] not in args.only:
            continue
        reuse = None
        if skip_snyk and args.reuse_snyk_dir:
            cand = args.reuse_snyk_dir / f"{target['name']}.sarif"
            if cand.exists():
                reuse = cand
        summaries.append(
            process_target(target, cfg, skip_snyk=skip_snyk, reuse_snyk=reuse)
        )

    rollup = {
        "generated_at": utc_now(),
        "opengrep_version": cfg.get("opengrep_version"),
        "targets": summaries,
    }
    (out_root / "rollup.json").write_text(json.dumps(rollup, indent=2) + "\n", encoding="utf-8")
    (out_root / "rollup.md").write_text(_render_rollup_md(rollup), encoding="utf-8")
    print(f"\nWrote {out_root / 'rollup.md'}")
    return 0


def _render_rollup_md(rollup: dict[str, Any]) -> str:
    lines = [
        f"# Benchmark compare rollup ({rollup.get('opengrep_version')})",
        "",
        f"Generated: `{rollup['generated_at']}`",
        "",
    ]
    for t in rollup["targets"]:
        lines.append(f"## {t['name']}")
        lines.append("")
        for arm, data in t["arms"].items():
            lines.append(f"- `{arm}`: findings={data.get('finding_count')} ok={data.get('ok')}")
        if "expectedresults" in t:
            lines.append("")
            lines.append("| Arm | TP | FN | FP-like | Precision | Recall | F1 |")
            lines.append("|-----|---:|---:|--------:|----------:|-------:|---:|")
            for arm in ("opengrep_intrafile", "opengrep_interfile", "snyk"):
                s = t["expectedresults"][arm]
                lines.append(
                    "| `{arm}` | {tp} | {fn} | {fp} | {p} | {r} | {f1} |".format(
                        arm=arm,
                        tp=s["tp"],
                        fn=s["fn"],
                        fp=s["fp_like"],
                        p=_fmt_metric(s.get("precision")),
                        r=_fmt_metric(s.get("recall")),
                        f1=_fmt_metric(s.get("f1")),
                    )
                )
        lines.append("")
    return "\n".join(lines)


def _fmt_metric(value: Any) -> str:
    return f"{value:.3f}" if isinstance(value, float) else "n/a"


if __name__ == "__main__":
    raise SystemExit(main())
