#!/usr/bin/env python3
"""Extract source/sink clusters from SARIF codeFlows into JSONL corpus rows."""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

SCHEMA_VERSION = "1.0"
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


# ---------------------------------------------------------------------------
# Rule metadata loaders
# ---------------------------------------------------------------------------


@dataclass
class RuleMeta:
    rule_id: str
    cwes: list[str] = field(default_factory=list)
    language: str | None = None
    severity: str | None = None


def load_yaml_rule_metadata(rules_dir: Path) -> dict[str, RuleMeta]:
    """Index rule YAML files under rules_dir by id suffix and full id."""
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
        meta_block = {}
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


# ---------------------------------------------------------------------------
# Flow step classification
# ---------------------------------------------------------------------------


@dataclass
class FlowStep:
    segment: str
    file_path: str
    rel_file: str
    line: int
    column: int
    role: str  # source | sink | propagator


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
        steps.append(
            FlowStep(
                segment=normalize_segment(snippet or ""),
                file_path=file_path,
                rel_file=rel_file.replace("\\", "/"),
                line=start_line,
                column=start_column,
                role=role,
            )
        )
    return steps


# ---------------------------------------------------------------------------
# Cluster aggregation
# ---------------------------------------------------------------------------


@dataclass
class ClusterBucket:
    segment: str
    count: int = 0
    examples: list[dict[str, Any]] = field(default_factory=list)

    def add(self, step: FlowStep, max_examples: int = 5) -> None:
        self.count += 1
        if len(self.examples) < max_examples:
            self.examples.append(
                {"file": step.rel_file, "line": step.line, "column": step.column}
            )


def aggregate_rule_clusters(
    code_flows: list[list[dict[str, Any]]],
    repo_path: str,
    uri_bases: dict[str, str],
    tool: str,
) -> tuple[int, dict[str, ClusterBucket], dict[str, ClusterBucket], dict[str, ClusterBucket]]:
    findings_with_flows = 0
    sources: dict[str, ClusterBucket] = {}
    sinks: dict[str, ClusterBucket] = {}
    propagators: dict[str, ClusterBucket] = {}

    for code_flow_list in code_flows:
        for code_flow in code_flow_list:
            for thread_flow in code_flow.get("threadFlows") or []:
                locations = thread_flow.get("locations") or []
                if not locations:
                    continue
                findings_with_flows += 1
                steps = extract_flow_steps(locations, repo_path, uri_bases, tool)
                for step in steps:
                    key = step.segment or f"<empty@{step.rel_file}:{step.line}>"
                    if step.role == "source":
                        bucket = sources.setdefault(key, ClusterBucket(segment=key))
                    elif step.role == "sink":
                        bucket = sinks.setdefault(key, ClusterBucket(segment=key))
                    else:
                        bucket = propagators.setdefault(key, ClusterBucket(segment=key))
                    bucket.add(step)

    return findings_with_flows, sources, sinks, propagators


def top_propagators(propagators: dict[str, ClusterBucket], n: int = 10) -> list[dict[str, Any]]:
    ranked = sorted(propagators.values(), key=lambda b: b.count, reverse=True)
    return [{"segment": b.segment, "count": b.count} for b in ranked[:n]]


def build_corpus_rows(
    sarif_path: str,
    repo_path: str,
    tool: str,
    scan_id: str,
    repo_meta: dict[str, Any],
    rules_dir: str | None,
    tool_version: str | None = None,
) -> list[dict[str, Any]]:
    with open(sarif_path, encoding="utf-8") as handle:
        sarif = json.load(handle)

    yaml_cache = load_yaml_rule_metadata(Path(rules_dir)) if rules_dir else {}
    rows: list[dict[str, Any]] = []

    for run in sarif.get("runs") or []:
        uri_bases = build_uri_base_map(run, repo_path)
        rule_index = build_rule_index(run)
        driver = ((run.get("tool") or {}).get("driver") or {})
        if not tool_version:
            tool_version = driver.get("semanticVersion") or driver.get("version")

        rule_flows: dict[str, list[list[dict[str, Any]]]] = defaultdict(list)
        rule_results: dict[str, list[dict[str, Any]]] = defaultdict(list)

        for result in run.get("results") or []:
            rule_id = result.get("ruleId")
            if not rule_id:
                continue
            rule_results[rule_id].append(result)
            if result.get("codeFlows"):
                rule_flows[rule_id].append(result["codeFlows"])

        for rule_id, flow_groups in rule_flows.items():
            rule = rule_index.get(rule_id)
            severity = resolve_severity(rule_results[rule_id][0], rule)
            sample_file = None
            for result in rule_results[rule_id]:
                for cf in result.get("codeFlows") or []:
                    for tf in cf.get("threadFlows") or []:
                        locs = tf.get("locations") or []
                        if locs:
                            loc = (locs[0].get("location") or {}).get("physicalLocation") or {}
                            art = loc.get("artifactLocation") or {}
                            try:
                                sample_file = resolve_artifact_path(art, uri_bases, repo_path)
                            except ValueError:
                                pass
                            break
                    if sample_file:
                        break
                if sample_file:
                    break

            language = resolve_language(tool, rule_id, rule, yaml_cache, sample_file)
            cwes = resolve_cwe(tool, rule_id, rule, yaml_cache)

            findings_count, sources, sinks, propagators = aggregate_rule_clusters(
                flow_groups, repo_path, uri_bases, tool
            )
            if findings_count <= 0 or not sources or not sinks:
                continue

            for source_key, source_bucket in sorted(
                sources.items(), key=lambda item: item[1].count, reverse=True
            ):
                for sink_key, sink_bucket in sorted(
                    sinks.items(), key=lambda item: item[1].count, reverse=True
                ):
                    rows.append(
                        {
                            "schema_version": SCHEMA_VERSION,
                            "scan_id": scan_id,
                            "tool": tool,
                            "tool_version": tool_version,
                            "repo": repo_meta,
                            "rule_id": rule_id,
                            "cwe": cwes,
                            "language": language,
                            "severity": severity,
                            "source": {
                                "segment": source_bucket.segment,
                                "count": source_bucket.count,
                                "examples": source_bucket.examples,
                            },
                            "sink": {
                                "segment": sink_bucket.segment,
                                "count": sink_bucket.count,
                                "examples": sink_bucket.examples,
                            },
                            "propagators_top": top_propagators(propagators),
                            "findings_with_flows": findings_count,
                            "cluster_findings": min(source_bucket.count, sink_bucket.count),
                        }
                    )

    rows.sort(
        key=lambda row: (
            row.get("repo", {}).get("name", ""),
            row.get("tool", ""),
            row.get("rule_id", ""),
            row.get("source", {}).get("segment", ""),
            row.get("sink", {}).get("segment", ""),
        )
    )
    return rows


# ---------------------------------------------------------------------------
# Parallel worker (must be top-level for ProcessPoolExecutor)
# ---------------------------------------------------------------------------


def _worker_extract(payload: dict[str, Any]) -> list[dict[str, Any]]:
    return build_corpus_rows(
        sarif_path=payload["sarif_path"],
        repo_path=payload["repo_path"],
        tool=payload["tool"],
        scan_id=payload["scan_id"],
        repo_meta=payload["repo_meta"],
        rules_dir=payload.get("rules_dir"),
        tool_version=payload.get("tool_version"),
    )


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
        "source_segment",
        "source_count",
        "sink_segment",
        "sink_count",
        "findings_with_flows",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    "tool": row.get("tool"),
                    "repo": (row.get("repo") or {}).get("name"),
                    "rule_id": row.get("rule_id"),
                    "cwe": ",".join(row.get("cwe") or []),
                    "language": row.get("language"),
                    "severity": row.get("severity"),
                    "source_segment": (row.get("source") or {}).get("segment"),
                    "source_count": (row.get("source") or {}).get("count"),
                    "sink_segment": (row.get("sink") or {}).get("segment"),
                    "sink_count": (row.get("sink") or {}).get("count"),
                    "findings_with_flows": row.get("findings_with_flows"),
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

    payloads = []
    for scan in scans:
        payloads.append(
            {
                "sarif_path": scan["sarif"],
                "repo_path": scan["repo"],
                "tool": scan.get("tool", "snyk"),
                "scan_id": scan.get("scan_id", ""),
                "repo_meta": scan.get("repo_meta") or {"name": Path(scan["repo"]).name, "path": scan["repo"]},
                "rules_dir": scan.get("rules_dir"),
                "tool_version": scan.get("tool_version"),
            }
        )

    if workers == 1 or len(payloads) <= 1:
        for payload in payloads:
            all_rows.extend(_worker_extract(payload))
    else:
        with ProcessPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_worker_extract, p) for p in payloads]
            for future in as_completed(futures):
                all_rows.extend(future.result())

    output_dir = Path(args.output_dir)
    fmt = args.format
    out_file = output_dir / f"corpus.{fmt}"
    if fmt == "csv":
        write_csv(out_file, all_rows)
    else:
        write_jsonl(out_file, all_rows)

    print(f"Batch wrote {len(all_rows)} rows to {out_file}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract source/sink clusters from SARIF.")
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
    extract.add_argument("--workers", type=int, default=1)
    extract.add_argument("--format", choices=["jsonl", "csv"], default="jsonl")
    extract.set_defaults(func=cmd_extract)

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

    batch = sub.add_parser("batch", help="Extract from a scan manifest")
    batch.add_argument("--manifest", required=True)
    batch.add_argument("--output-dir", required=True)
    batch.add_argument("--workers", type=int, default=8)
    batch.add_argument("--format", choices=["jsonl", "csv"], default="jsonl")
    batch.set_defaults(func=cmd_batch)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command:
        return args.func(args)

    # Back-compat: python sarif-extract.py --sarif ... --repo ...
    if args.sarif and args.repo and args.tool and args.output:
        return cmd_extract(args)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
