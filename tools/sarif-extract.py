#!/usr/bin/env python3
"""Extract per-flow source/sink rows from SARIF codeFlows into JSONL corpus."""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

SCHEMA_VERSION = "1.0"
REPO_ROOT = Path(__file__).resolve().parents[1]

CREDENTIAL_RULE_RE = re.compile(
    r"(NoHardcodedCredentials|HardcodedPassword|HardcodedNonCryptoSecret|HardcodedSecret|"
    r"NoHardcodedPasswords|InsecureSecret)",
    re.IGNORECASE,
)

LANG_TAGS = {
    "java",
    "python",
    "javascript",
    "typescript",
    "go",
    "csharp",
    "ruby",
    "php",
    "kotlin",
    "scala",
    "rust",
    "swift",
    "c",
    "cpp",
}
EXT_LANG = {
    ".java": "java",
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".kt": "kotlin",
    ".scala": "scala",
    ".rs": "rust",
    ".swift": "swift",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
}


# ---------------------------------------------------------------------------
# SARIF path / snippet helpers (ported from semantic-cluster-analysis.py)
# ---------------------------------------------------------------------------


def build_uri_base_map(run: dict[str, Any], repo_path: str) -> dict[str, str]:
    bases = {
        entry["id"]: entry["uri"]
        for entry in run.get("originalUriBaseIds", []) or []
        if entry.get("id") and entry.get("uri")
    }
    bases.setdefault("%SRCROOT%", repo_path)
    return bases


def uri_to_path(uri: str) -> str:
    if uri.startswith("file://"):
        parsed = urlparse(uri)
        path = unquote(parsed.path)
        if os.name == "nt" and len(path) >= 3 and path[0] == "/" and path[2] == ":":
            path = path[1:]
        return os.path.normpath(path)
    if os.path.isabs(uri):
        return os.path.normpath(uri)
    return uri


def resolve_artifact_path(
    artifact_location: dict[str, Any], uri_bases: dict[str, str], repo_path: str
) -> str:
    uri = artifact_location.get("uri")
    if not uri:
        raise ValueError("artifactLocation.uri is required")

    uri = uri_to_path(uri)
    if os.path.isabs(uri):
        return uri

    base_id = artifact_location.get("uriBaseId")
    if base_id and base_id in uri_bases:
        base = uri_to_path(uri_bases[base_id])
        if not os.path.isabs(base):
            base = os.path.join(repo_path, base)
        return os.path.normpath(os.path.join(base, uri))

    return os.path.normpath(os.path.join(repo_path, uri))


def region_bounds(region: dict[str, Any]) -> tuple[int, int, int, int]:
    start_line = region.get("startLine", 1)
    end_line = region.get("endLine", start_line)
    start_column = region.get("startColumn", 1)
    end_column = region.get("endColumn", start_column)
    return start_line, start_column, end_line, end_column


def region_snippet(region: dict[str, Any]) -> str | None:
    snippet = region.get("snippet")
    if isinstance(snippet, dict):
        text = snippet.get("text")
        if text is not None:
            return text
    return None


def read_region_segment(
    file_path: str, start_line: int, start_column: int, end_line: int, end_column: int
) -> str:
    with open(file_path, encoding="utf-8", errors="ignore") as handle:
        lines = handle.readlines()

    if start_line < 1 or end_line > len(lines):
        raise IndexError(f"region {start_line}:{start_column}-{end_line}:{end_column} outside file")

    if start_line == end_line:
        line = lines[start_line - 1]
        return line[start_column - 1 : end_column]

    parts: list[str] = []
    for line_no in range(start_line, end_line + 1):
        line = lines[line_no - 1]
        if line_no == start_line:
            parts.append(line[start_column - 1 :])
        elif line_no == end_line:
            parts.append(line[:end_column])
        else:
            parts.append(line)
    return "".join(parts)


def normalize_segment(text: str, max_len: int = 500) -> str:
    normalized = " ".join(text.split())
    if len(normalized) > max_len:
        return normalized[:max_len]
    return normalized


def parse_cwe_from_metadata(meta: dict[str, Any]) -> list[str]:
    cwes: list[str] = []
    for item in meta.get("cwe") or []:
        match = re.match(r"(CWE-\d+)", str(item))
        if match:
            cwes.append(match.group(1))
    return cwes


def infer_language_from_path(file_path: str) -> str | None:
    ext = Path(file_path).suffix.lower()
    return EXT_LANG.get(ext)


def infer_language_from_rule_id(rule_id: str) -> str | None:
    lower = rule_id.lower()
    for lang in LANG_TAGS:
        if lower.startswith(f"{lang}/") or f"/{lang}/" in lower or f".{lang}." in lower:
            return lang
    return None


@dataclass
class RuleMeta:
    rule_id: str
    cwes: list[str]
    language: str | None
    severity: str | None


def load_yaml_rule_metadata(rules_dir: Path) -> dict[str, RuleMeta]:
    cache: dict[str, RuleMeta] = {}
    if not rules_dir.is_dir():
        return cache

    for path in rules_dir.rglob("*.yml"):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rule_ids = re.findall(r"^\s*-\s*id:\s*(\S+)", text, re.MULTILINE)
        if not rule_ids:
            continue
        meta_block: dict[str, Any] = {}
        cwe_match = re.search(r"^\s*cwe:\s*\n((?:\s*-\s*.+\n)+)", text, re.MULTILINE)
        if cwe_match:
            meta_block["cwe"] = re.findall(r"-\s*(.+)", cwe_match.group(1))
        lang_match = re.search(r"^\s*languages:\s*\n((?:\s*-\s*.+\n)+)", text, re.MULTILINE)
        languages = re.findall(r"-\s*(\S+)", lang_match.group(1)) if lang_match else []
        sev_match = re.search(r"^\s*severity:\s*(\S+)", text, re.MULTILINE)
        severity = sev_match.group(1).lower() if sev_match else None

        for rule_id in rule_ids:
            entry = RuleMeta(
                rule_id=rule_id,
                cwes=parse_cwe_from_metadata(meta_block),
                language=languages[0] if languages else None,
                severity=severity,
            )
            cache[rule_id] = entry
            suffix = rule_id.split(".")[-1]
            cache.setdefault(suffix, entry)
    return cache


def build_rule_index(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tool = (run.get("tool") or {}).get("driver") or {}
    rules: dict[str, dict[str, Any]] = {}
    for rule in tool.get("rules") or []:
        rule_id = rule.get("id")
        if rule_id:
            rules[rule_id] = rule
    return rules


def resolve_severity(result: dict[str, Any], rule: dict[str, Any] | None) -> str:
    level = result.get("level")
    if level:
        return str(level)
    if rule:
        default = (rule.get("defaultConfiguration") or {}).get("level")
        if default:
            return str(default)
        props = rule.get("properties") or {}
        if props.get("severity"):
            return str(props["severity"]).lower()
    return "warning"


def resolve_cwe(
    tool: str,
    rule_id: str,
    rule: dict[str, Any] | None,
    yaml_cache: dict[str, RuleMeta],
) -> list[str]:
    if rule:
        props = rule.get("properties") or {}
        cwe_prop = props.get("cwe")
        if isinstance(cwe_prop, list) and cwe_prop:
            return [str(c) for c in cwe_prop]
        if isinstance(cwe_prop, str) and cwe_prop:
            return [cwe_prop]

    if tool == "opengrep":
        meta = yaml_cache.get(rule_id) or yaml_cache.get(rule_id.split(".")[-1])
        if meta:
            return meta.cwes
    return []


def resolve_language(
    tool: str,
    rule_id: str,
    rule: dict[str, Any] | None,
    yaml_cache: dict[str, RuleMeta],
    sample_file: str | None,
) -> str | None:
    if rule:
        tags = (rule.get("properties") or {}).get("tags") or []
        for tag in tags:
            tag_lower = str(tag).lower()
            if tag_lower in LANG_TAGS:
                return tag_lower

    if tool == "opengrep":
        meta = yaml_cache.get(rule_id) or yaml_cache.get(rule_id.split(".")[-1])
        if meta and meta.language:
            return meta.language

    from_rule = infer_language_from_rule_id(rule_id)
    if from_rule:
        return from_rule
    if sample_file:
        return infer_language_from_path(sample_file)
    return None


def finding_message(result: dict[str, Any]) -> str:
    msg = result.get("message") or {}
    return str(msg.get("text") or "")


# ---------------------------------------------------------------------------
# Flow step extraction
# ---------------------------------------------------------------------------


@dataclass
class FlowStep:
    segment: str
    rel_file: str
    line: int
    column: int
    role: str


def location_message(location: dict[str, Any]) -> str:
    msg = location.get("message") or {}
    return str(msg.get("text") or "")


def classify_step(
    index: int,
    num_locations: int,
    location: dict[str, Any],
    tool: str,
) -> str:
    if num_locations == 1:
        return "sink"
    msg = location_message(location)
    if tool == "opengrep":
        if msg.startswith("Source:"):
            return "source"
        if msg.startswith("Sink:"):
            return "sink"
    if index == 0:
        return "source"
    if index == num_locations - 1:
        return "sink"
    return "propagator"


def extract_flow_steps(
    locations: list[dict[str, Any]],
    repo_path: str,
    uri_bases: dict[str, str],
    tool: str,
) -> list[FlowStep]:
    steps: list[FlowStep] = []
    num_locations = len(locations)
    for index, loc_ref in enumerate(locations):
        location = loc_ref.get("location") or {}
        physical = location.get("physicalLocation") or {}
        artifact = physical.get("artifactLocation") or {}
        region = physical.get("region") or {}
        start_line, start_column, end_line, end_column = region_bounds(region)

        try:
            file_path = resolve_artifact_path(artifact, uri_bases, repo_path)
        except ValueError:
            continue

        snippet = region_snippet(region)
        if snippet is None:
            try:
                snippet = read_region_segment(
                    file_path, start_line, start_column, end_line, end_column
                )
            except (OSError, IndexError):
                snippet = ""

        rel_file = file_path
        try:
            rel_file = os.path.relpath(file_path, repo_path)
        except ValueError:
            pass

        role = classify_step(index, num_locations, location, tool)
        segment = normalize_segment(snippet or "")
        if not segment:
            segment = f"<empty@{rel_file.replace(chr(92), '/')}:{start_line}>"
        steps.append(
            FlowStep(
                segment=segment,
                rel_file=rel_file.replace("\\", "/"),
                line=start_line,
                column=start_column,
                role=role,
            )
        )
    return steps


def step_to_dict(step: FlowStep) -> dict[str, Any]:
    return {
        "segment": step.segment,
        "file": step.rel_file,
        "line": step.line,
        "column": step.column,
    }


def is_credential_rule(rule_id: str) -> bool:
    return bool(CREDENTIAL_RULE_RE.search(rule_id))


def classify_flow_kind(rule_id: str, steps: list[FlowStep], source: FlowStep, sink: FlowStep) -> str:
    if is_credential_rule(rule_id):
        return "credential"
    if len(steps) <= 1:
        return "point"
    same_line = len({(s.rel_file, s.line) for s in steps}) == 1
    if same_line and source.segment == sink.segment:
        return "point"
    if source.rel_file == sink.rel_file and source.line == sink.line and source.segment == sink.segment:
        return "point"
    return "path"


def extract_flow_row(
    *,
    result: dict[str, Any],
    result_index: int,
    flow_index: int,
    thread_index: int,
    locations: list[dict[str, Any]],
    repo_path: str,
    uri_bases: dict[str, str],
    tool: str,
    tool_version: str | None,
    scan_id: str,
    repo_meta: dict[str, Any],
    rule_index: dict[str, dict[str, Any]],
    yaml_cache: dict[str, RuleMeta],
) -> dict[str, Any] | None:
    rule_id = result.get("ruleId") or ""
    if not rule_id:
        return None

    steps = extract_flow_steps(locations, repo_path, uri_bases, tool)
    if not steps:
        return None

    source_steps = [s for s in steps if s.role == "source"]
    sink_steps = [s for s in steps if s.role == "sink"]
    propagator_steps = [s for s in steps if s.role == "propagator"]

    source = source_steps[0] if source_steps else steps[0]
    sink = sink_steps[-1] if sink_steps else steps[-1]

    rule = rule_index.get(rule_id)
    sample_file = source.rel_file or sink.rel_file

    row: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "scan_id": scan_id,
        "tool": tool,
        "tool_version": tool_version,
        "repo": repo_meta,
        "rule_id": rule_id,
        "cwe": resolve_cwe(tool, rule_id, rule, yaml_cache),
        "language": resolve_language(tool, rule_id, rule, yaml_cache, sample_file),
        "severity": resolve_severity(result, rule),
        "finding_message": finding_message(result),
        "flow_kind": classify_flow_kind(rule_id, steps, source, sink),
        "flow_steps": len(steps),
        "source": step_to_dict(source),
        "sink": step_to_dict(sink),
        "propagators": [step_to_dict(s) for s in propagator_steps],
        "flow_chain": [
            {"step": i, "role": s.role, **step_to_dict(s)} for i, s in enumerate(steps)
        ],
        "result_index": result_index,
        "flow_index": flow_index,
        "thread_index": thread_index,
    }
    return row


def build_corpus_rows(
    sarif_path: str,
    repo_path: str,
    tool: str,
    scan_id: str,
    repo_meta: dict[str, Any],
    rules_dir: str | None = None,
    tool_version: str | None = None,
    workers: int = 1,
) -> list[dict[str, Any]]:
    with open(sarif_path, encoding="utf-8") as handle:
        sarif = json.load(handle)

    yaml_cache = load_yaml_rule_metadata(Path(rules_dir)) if rules_dir else {}
    flow_jobs: list[dict[str, Any]] = []

    for run in sarif.get("runs") or []:
        uri_bases = build_uri_base_map(run, repo_path)
        rule_index = build_rule_index(run)
        driver = ((run.get("tool") or {}).get("driver") or {})
        run_tool_version = tool_version or driver.get("semanticVersion") or driver.get("version")

        for result_index, result in enumerate(run.get("results") or []):
            if not result.get("codeFlows"):
                continue
            for flow_index, code_flow in enumerate(result.get("codeFlows") or []):
                for thread_index, thread_flow in enumerate(code_flow.get("threadFlows") or []):
                    locations = thread_flow.get("locations") or []
                    if not locations:
                        continue
                    flow_jobs.append(
                        {
                            "result": result,
                            "result_index": result_index,
                            "flow_index": flow_index,
                            "thread_index": thread_index,
                            "locations": locations,
                            "repo_path": repo_path,
                            "uri_bases": uri_bases,
                            "tool": tool,
                            "tool_version": run_tool_version,
                            "scan_id": scan_id,
                            "repo_meta": repo_meta,
                            "rule_index": rule_index,
                            "yaml_cache": yaml_cache,
                        }
                    )

    rows: list[dict[str, Any]] = []
    if workers <= 1 or len(flow_jobs) <= 1:
        for job in flow_jobs:
            row = _extract_flow_job(job)
            if row:
                rows.append(row)
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_extract_flow_job, job) for job in flow_jobs]
            for future in as_completed(futures):
                row = future.result()
                if row:
                    rows.append(row)

    rows.sort(
        key=lambda row: (
            row.get("repo", {}).get("name", ""),
            row.get("tool", ""),
            row.get("rule_id", ""),
            row.get("result_index", 0),
            row.get("flow_index", 0),
            row.get("thread_index", 0),
        )
    )
    return rows


def _extract_flow_job(job: dict[str, Any]) -> dict[str, Any] | None:
    return extract_flow_row(
        result=job["result"],
        result_index=job["result_index"],
        flow_index=job["flow_index"],
        thread_index=job["thread_index"],
        locations=job["locations"],
        repo_path=job["repo_path"],
        uri_bases=job["uri_bases"],
        tool=job["tool"],
        tool_version=job["tool_version"],
        scan_id=job["scan_id"],
        repo_meta=job["repo_meta"],
        rule_index=job["rule_index"],
        yaml_cache=job["yaml_cache"],
    )


def _worker_extract(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return build_corpus_rows(
        sarif_path=payload["sarif_path"],
        repo_path=payload["repo_path"],
        tool=payload["tool"],
        scan_id=payload["scan_id"],
        repo_meta=payload["repo_meta"],
        rules_dir=payload.get("rules_dir"),
        tool_version=payload.get("tool_version"),
        workers=payload.get("workers", 1),
    )


# ---------------------------------------------------------------------------
# Manifest helpers
# ---------------------------------------------------------------------------


def build_regenerate_manifest(
    snyk_root: Path,
    work_root: Path,
    tool: str = "snyk",
) -> dict[str, Any]:
    scans: list[dict[str, Any]] = []
    if not snyk_root.is_dir():
        return {"scans": scans}

    for repo_dir in sorted(snyk_root.iterdir()):
        if not repo_dir.is_dir():
            continue
        sarif_path = repo_dir / "snyk.sarif"
        if not sarif_path.exists() or sarif_path.stat().st_size == 0:
            continue
        repo_name = repo_dir.name
        repo_path = work_root / repo_name
        if not repo_path.is_dir():
            continue
        status_path = repo_dir / "scan_status.json"
        scan_id = f"regen_{repo_name}"
        if status_path.exists():
            try:
                status = json.loads(status_path.read_text(encoding="utf-8"))
                scan_id = status.get("scan_id") or scan_id
            except (json.JSONDecodeError, OSError):
                pass
        scans.append(
            {
                "sarif": str(sarif_path.resolve()),
                "repo": str(repo_path.resolve()),
                "tool": tool,
                "scan_id": scan_id,
                "repo_meta": {
                    "name": repo_name,
                    "url": "",
                    "ref": "",
                    "path": str(repo_path.resolve()),
                },
            }
        )
    return {"scans": scans}


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "tool",
        "repo",
        "rule_id",
        "cwe",
        "language",
        "severity",
        "flow_kind",
        "source_segment",
        "source_file",
        "source_line",
        "sink_segment",
        "sink_file",
        "sink_line",
        "flow_steps",
        "result_index",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            src = row.get("source") or {}
            snk = row.get("sink") or {}
            writer.writerow(
                {
                    "tool": row.get("tool"),
                    "repo": (row.get("repo") or {}).get("name"),
                    "rule_id": row.get("rule_id"),
                    "cwe": ",".join(row.get("cwe") or []),
                    "language": row.get("language"),
                    "severity": row.get("severity"),
                    "flow_kind": row.get("flow_kind"),
                    "source_segment": src.get("segment"),
                    "source_file": src.get("file"),
                    "source_line": src.get("line"),
                    "sink_segment": snk.get("segment"),
                    "sink_file": snk.get("file"),
                    "sink_line": snk.get("line"),
                    "flow_steps": row.get("flow_steps"),
                    "result_index": row.get("result_index"),
                }
            )


def cmd_extract(args: argparse.Namespace) -> int:
    repo_path = os.path.abspath(args.repo)
    scan_id = args.scan_id or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    repo_meta = {
        "name": args.repo_name or Path(repo_path).name,
        "url": args.repo_url or "",
        "ref": args.repo_ref or "",
        "path": repo_path,
    }

    rows = build_corpus_rows(
        sarif_path=args.sarif,
        repo_path=repo_path,
        tool=args.tool,
        scan_id=scan_id,
        repo_meta=repo_meta,
        rules_dir=args.rules_dir,
        workers=max(1, args.workers),
    )

    output = Path(args.output)
    if args.format == "csv":
        write_csv(output, rows)
    else:
        write_jsonl(output, rows)

    print(f"Wrote {len(rows)} rows to {output}", file=sys.stderr)
    return 0


def cmd_batch(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    with manifest_path.open(encoding="utf-8") as handle:
        manifest = json.load(handle)

    scans = manifest.get("scans") or []
    all_rows: list[dict[str, Any]] = []
    workers = max(1, args.workers)
    per_repo_workers = max(1, getattr(args, "flow_workers", 1))

    payloads = []
    for scan in scans:
        payloads.append(
            {
                "sarif_path": scan["sarif"],
                "repo_path": scan["repo"],
                "tool": scan.get("tool", "snyk"),
                "scan_id": scan.get("scan_id", ""),
                "repo_meta": scan.get("repo_meta")
                or {"name": Path(scan["repo"]).name, "path": scan["repo"]},
                "rules_dir": scan.get("rules_dir"),
                "tool_version": scan.get("tool_version"),
                "workers": per_repo_workers,
            }
        )

    output_dir = Path(args.output_dir)
    fmt = args.format

    if workers == 1 or len(payloads) <= 1:
        for payload in payloads:
            rows = _worker_extract(payload)
            all_rows.extend(rows)
            if args.per_repo:
                repo_name = (payload["repo_meta"] or {}).get("name") or Path(payload["repo_path"]).name
                repo_out = output_dir / "snyk" / repo_name / f"corpus.{fmt}"
                if fmt == "csv":
                    write_csv(repo_out, rows)
                else:
                    write_jsonl(repo_out, rows)
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futures = {pool.submit(_worker_extract, p): p for p in payloads}
            for future in as_completed(futures):
                payload = futures[future]
                rows = future.result()
                all_rows.extend(rows)
                if args.per_repo:
                    repo_name = (payload["repo_meta"] or {}).get("name") or Path(payload["repo_path"]).name
                    repo_out = output_dir / "snyk" / repo_name / f"corpus.{fmt}"
                    if fmt == "csv":
                        write_csv(repo_out, rows)
                    else:
                        write_jsonl(repo_out, rows)

    out_file = output_dir / f"corpus.{fmt}"
    if fmt == "csv":
        write_csv(out_file, all_rows)
    else:
        write_jsonl(out_file, all_rows)

    print(f"Batch wrote {len(all_rows)} rows to {out_file}", file=sys.stderr)
    return 0


def cmd_build_manifest(args: argparse.Namespace) -> int:
    snyk_root = Path(args.snyk_root).resolve()
    work_root = Path(args.work_root).resolve()
    manifest = build_regenerate_manifest(snyk_root, work_root, tool=args.tool)
    out = Path(args.output).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Wrote manifest with {len(manifest['scans'])} scans to {out}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract per-flow source/sink rows from SARIF.")
    sub = parser.add_subparsers(dest="command")

    extract = sub.add_parser("extract", help="Extract from a single SARIF file")
    extract.add_argument("--sarif", required=True)
    extract.add_argument("--repo", required=True)
    extract.add_argument("--tool", required=True, choices=["snyk", "opengrep"])
    extract.add_argument("--output", required=True)
    extract.add_argument("--rules-dir", default=None)
    extract.add_argument("--scan-id", default=None)
    extract.add_argument("--repo-name", default=None)
    extract.add_argument("--repo-url", default=None)
    extract.add_argument("--repo-ref", default=None)
    extract.add_argument("--workers", type=int, default=8)
    extract.add_argument("--format", choices=["jsonl", "csv"], default="jsonl")
    extract.set_defaults(func=cmd_extract)

    batch = sub.add_parser("batch", help="Extract from a scan manifest")
    batch.add_argument("--manifest", required=True)
    batch.add_argument("--output-dir", required=True)
    batch.add_argument("--workers", type=int, default=8, help="Parallel SARIF files")
    batch.add_argument(
        "--flow-workers",
        type=int,
        default=4,
        help="Parallel threadFlows within each SARIF file",
    )
    batch.add_argument("--per-repo", action="store_true", help="Write per-repo corpus files")
    batch.add_argument("--format", choices=["jsonl", "csv"], default="jsonl")
    batch.set_defaults(func=cmd_batch)

    manifest = sub.add_parser("build-manifest", help="Build batch manifest from existing SARIF outputs")
    manifest.add_argument(
        "--snyk-root",
        default=str(REPO_ROOT / "outputs" / "corpus" / "snyk"),
    )
    manifest.add_argument(
        "--work-root",
        default=str(REPO_ROOT / "work" / "corpus-repos"),
    )
    manifest.add_argument("--tool", default="snyk", choices=["snyk", "opengrep"])
    manifest.add_argument(
        "--output",
        default=str(REPO_ROOT / "outputs" / "corpus" / "regenerate-manifest.json"),
    )
    manifest.set_defaults(func=cmd_build_manifest)

    # Legacy single-file invocation (no subcommand)
    parser.add_argument("--sarif", default=None)
    parser.add_argument("--repo", default=None)
    parser.add_argument("--tool", default=None, choices=["snyk", "opengrep"])
    parser.add_argument("--output", default=None)
    parser.add_argument("--rules-dir", default=None)
    parser.add_argument("--scan-id", default=None)
    parser.add_argument("--repo-name", default=None)
    parser.add_argument("--repo-url", default=None)
    parser.add_argument("--repo-ref", default=None)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--format", choices=["jsonl", "csv"], default="jsonl")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command:
        return args.func(args)

    if args.sarif and args.repo and args.tool and args.output:
        return cmd_extract(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
