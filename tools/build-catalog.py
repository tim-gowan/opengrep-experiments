#!/usr/bin/env python3
"""Build packs/nontaint/catalog/{flows,apis}.jsonl from SARIF corpus + research."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET_LANGS = {
    "python",
    "javascript",
    "typescript",
    "java",
    "csharp",
    "rust",
    "go",
    "c",
    "cpp",
}

# Map Snyk / corpus language labels
LANG_ALIASES = {
    "js": "javascript",
    "ts": "typescript",
    "tsx": "typescript",
    "c++": "cpp",
    "cplusplus": "cpp",
    "c#": "csharp",
    "cs": "csharp",
}

GENERIC_APIS = {
    "",
    "...",
    "print",
    "println",
    "log",
    "console.log",
    "toString",
    "valueOf",
    "equals",
    "hashCode",
}

CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
SEGMENT_CALL_RE = re.compile(
    r"([A-Za-z_][\w\.]*(?:<[^>]+>)?)\s*\(",
)
SEGMENT_ATTR_RE = re.compile(
    r"([A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)+)",
)


def norm_lang(lang: str | None) -> str | None:
    if not lang:
        return None
    lang = lang.strip().lower()
    lang = LANG_ALIASES.get(lang, lang)
    return lang if lang in TARGET_LANGS else None


def primary_cwe(cwes: list[str] | None) -> str | None:
    if not cwes:
        return None
    for item in cwes:
        m = CWE_RE.search(str(item))
        if m:
            return f"CWE-{m.group(1)}"
    return None


def normalize_segment(segment: str | None) -> str:
    if not segment:
        return ""
    text = " ".join(segment.strip().split())
    if len(text) > 200:
        text = text[:200]
    return text


def guess_api_from_segment(segment: str) -> str:
    seg = normalize_segment(segment)
    if not seg:
        return ""
    m = SEGMENT_CALL_RE.search(seg)
    if m:
        return m.group(1).rstrip(".")
    m = SEGMENT_ATTR_RE.search(seg)
    if m:
        return m.group(1)
    # bare identifier
    tok = re.match(r"[A-Za-z_][\w\.]*", seg)
    return tok.group(0) if tok else seg[:80]


def guess_library(api: str, lang: str | None, repo_name: str | None = None) -> str:
    api_l = api.lower()
    # package-ish prefixes
    known = [
        ("flask", "flask"),
        ("django", "django"),
        ("fastapi", "fastapi"),
        ("jinja2", "jinja2"),
        ("subprocess", "subprocess"),
        ("pickle", "pickle"),
        ("yaml", "yaml"),
        ("requests.", "requests"),
        ("child_process", "child_process"),
        ("express", "express"),
        ("req.", "express"),
        ("res.", "express"),
        ("nestjs", "nestjs"),
        ("typeorm", "typeorm"),
        ("sequelize", "sequelize"),
        ("mysql", "mysql"),
        ("fs.", "fs"),
        ("runtime.getruntime", "java.lang"),
        ("processbuilder", "java.lang"),
        ("getparameter", "javax.servlet"),
        ("getquerystring", "javax.servlet"),
        ("getcookies", "javax.servlet"),
        ("getwriter", "javax.servlet"),
        ("jdbc", "spring-jdbc"),
        ("requestparam", "spring-web"),
        ("pathvariable", "spring-web"),
        ("requestbody", "spring-web"),
        ("objectmapper", "jackson"),
        ("process.start", "System"),
        ("sqlcommand", "System.Data"),
        ("fromquery", "aspnetcore"),
        ("frombody", "aspnetcore"),
        ("request.query", "aspnetcore"),
        ("exec.command", "os/exec"),
        ("database/sql", "database/sql"),
        ("gin.", "gin"),
        ("echo.", "echo"),
        ("sqlx::", "sqlx"),
        ("diesel::", "diesel"),
        ("command::new", "std::process"),
        ("axum::", "axum"),
        ("actix", "actix-web"),
        ("std::system", "cstdlib"),
        ("std::cin", "fstream"),
    ]
    for needle, lib in known:
        if needle in api_l:
            return lib

    if api_l in {"eval", "exec", "function"}:
        return "builtins"
    if api_l in {"system", "execve", "execl", "execlp"}:
        return "stdlib" if lang == "c" else ("cstdlib" if lang == "cpp" else "os")
    if api_l in {"strcpy", "strcat", "gets", "fgets", "scanf", "printf", "sprintf"}:
        return "stdio" if lang in {"c", "cpp"} else "stdlib"

    if repo_name:
        # use repo as weak library hint for mined evidence
        cleaned = re.sub(r"[^a-z0-9._+-]+", "-", repo_name.lower()).strip("-")
        if cleaned:
            return cleaned
    return "unknown"


def pattern_from_api(api: str, segment: str) -> str:
    """Produce a conservative Opengrep search pattern."""
    api = api.strip()
    seg = normalize_segment(segment)
    if not api:
        return seg[:120] if seg else "..."

    # Prefer call form
    if "(" in seg or api.endswith(")"):
        base = api.split("(")[0].strip()
        if not base:
            base = api
        # Keep dotted / namespaced forms; use metavars for receivers when dotted method
        parts = base.split(".")
        if len(parts) >= 2 and parts[0][0:1].islower() and parts[0] not in {
            "os",
            "sys",
            "fs",
            "req",
            "res",
            "child_process",
            "subprocess",
            "pickle",
            "yaml",
            "exec",
            "sqlx",
            "diesel",
            "template",
            "env",
        }:
            # instance method: $OBJ.method(...)
            method = parts[-1]
            return f"$OBJ.{method}(...)"
        return f"{base}(...)"

    if "." in api or "::" in api:
        return api
    return f"{api}(...)"


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


def write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
            n += 1
    return n


def flow_to_api_rows(flow: dict[str, Any], origin: str = "mined") -> list[dict[str, Any]]:
    lang = norm_lang(flow.get("language"))
    if not lang:
        return []
    cwe = primary_cwe(flow.get("cwe") or [])
    if not cwe:
        return []

    repo = (flow.get("repo") or {}).get("name") if isinstance(flow.get("repo"), dict) else flow.get("repo_name")
    out: list[dict[str, Any]] = []

    def add(role: str, node: dict[str, Any] | None) -> None:
        if not node:
            return
        segment = normalize_segment(node.get("segment"))
        api = guess_api_from_segment(segment)
        if not api or api.lower() in GENERIC_APIS:
            return
        library = guess_library(api, lang, repo)
        out.append(
            {
                "lang": lang,
                "library": library,
                "role": role,
                "cwe": [cwe],
                "api": api,
                "api_norm": api.lower(),
                "pattern": pattern_from_api(api, segment),
                "segment": segment,
                "fqn": api,
                "origin": origin,
                "repo": repo,
                "rule_id": flow.get("rule_id"),
                "severity": flow.get("severity"),
                "tool": flow.get("tool"),
                "file": node.get("file"),
                "line": node.get("line"),
            }
        )

    flow_kind = flow.get("flow_kind")
    source = flow.get("source")
    sink = flow.get("sink")
    if flow_kind == "point" or (source and sink and source == sink):
        add("sink", sink or source)
    else:
        add("source", source)
        add("sink", sink)
    return out


def extract_existing_corpus(corpus_path: Path) -> tuple[list[dict], list[dict]]:
    flows = []
    apis = []
    for row in load_jsonl(corpus_path):
        lang = norm_lang(row.get("language"))
        if not lang:
            continue
        # keep flow evidence for target langs
        flows.append(row)
        apis.extend(flow_to_api_rows(row, origin="mined"))
    return flows, apis


def run_sarif_extract_batch(manifest_path: Path, output_jsonl: Path) -> list[dict]:
    """Invoke sarif-extract batch when a regenerate-style manifest exists."""
    import subprocess

    extract = REPO_ROOT / "tools" / "sarif-extract.py"
    if not manifest_path.exists() or not extract.exists():
        return []
    output_jsonl.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        str(extract),
        "batch",
        "--manifest",
        str(manifest_path),
        "--output-dir",
        str(output_jsonl.parent),
        "--workers",
        "4",
        "--format",
        "jsonl",
    ]
    print("RUN", " ".join(cmd), file=sys.stderr)
    subprocess.run(cmd, check=False)
    # batch writes corpus.jsonl in output-dir
    produced = output_jsonl.parent / "corpus.jsonl"
    if produced.exists() and produced != output_jsonl:
        rows = load_jsonl(produced)
        write_jsonl(output_jsonl, rows)
        return rows
    return load_jsonl(output_jsonl)


def extract_local_sarifs(local_dir: Path, work_map: dict[str, Path]) -> list[dict]:
    """Extract each local SARIF with sarif-extract extract subcommand."""
    import subprocess

    extract = REPO_ROOT / "tools" / "sarif-extract.py"
    rows: list[dict] = []
    if not local_dir.exists():
        return rows
    tmp_dir = REPO_ROOT / "work" / "sarif" / "extract-tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    for sarif in sorted(local_dir.glob("*.sarif")):
        name = sarif.stem
        repo_path = work_map.get(name)
        if repo_path is None:
            # try G:/GitHub/<name>
            candidate = Path(f"G:/GitHub/{name}")
            repo_path = candidate if candidate.exists() else REPO_ROOT
        out = tmp_dir / f"{name}.jsonl"
        cmd = [
            sys.executable,
            str(extract),
            "extract",
            "--sarif",
            str(sarif),
            "--repo",
            str(repo_path),
            "--tool",
            "snyk",
            "--output",
            str(out),
            "--repo-name",
            name,
            "--workers",
            "4",
        ]
        print("EXTRACT", name, file=sys.stderr)
        subprocess.run(cmd, check=False)
        rows.extend(load_jsonl(out))
    return rows


def load_research_builtins(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = []
    for item in data.get("apis", []):
        lang = norm_lang(item.get("lang"))
        if not lang:
            continue
        cwe = primary_cwe(item.get("cwe") or [])
        if not cwe:
            continue
        api = item.get("api") or item.get("fqn") or ""
        rows.append(
            {
                "lang": lang,
                "library": item.get("library") or "unknown",
                "role": item.get("role") or "sink",
                "cwe": [cwe],
                "api": api,
                "api_norm": api.lower(),
                "pattern": item.get("pattern") or pattern_from_api(api, api),
                "segment": api,
                "fqn": item.get("fqn") or api,
                "origin": "research",
                "repo": None,
                "rule_id": None,
                "severity": "error",
                "tool": "research-builtins",
                "file": None,
                "line": None,
            }
        )
    return rows


def mine_semgrep_rules(paths: list[str]) -> list[dict[str, Any]]:
    """Best-effort scrape of pattern-sources/sinks + metadata.cwe from YAML rules."""
    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None

    rows: list[dict[str, Any]] = []
    for root_s in paths:
        root = Path(root_s)
        if not root.exists():
            continue
        for yml in root.rglob("*.yaml"):
            if yml.name.endswith(".test.yaml"):
                continue
            _mine_one_rule_file(yml, rows, yaml)
        for yml in root.rglob("*.yml"):
            if yml.name.endswith(".test.yml"):
                continue
            _mine_one_rule_file(yml, rows, yaml)
    return rows


def _mine_one_rule_file(path: Path, rows: list[dict], yaml_mod: Any) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return
    # Fast reject
    if "pattern-sinks" not in text and "pattern-sources" not in text:
        return
    data = None
    if yaml_mod is not None:
        try:
            data = yaml_mod.safe_load(text)
        except Exception:
            data = None
    if not isinstance(data, dict):
        # regex fallback for cwe + languages
        cwe_m = CWE_RE.findall(text)
        if not cwe_m:
            return
        lang_m = re.search(r"languages:\s*\[([^\]]+)\]", text)
        langs = []
        if lang_m:
            langs = [norm_lang(x.strip(" '\"\n")) for x in lang_m.group(1).split(",")]
            langs = [x for x in langs if x]
        if not langs:
            return
        cwe = f"CWE-{cwe_m[0]}"
        lib = path.parent.name if path.parent.name not in {"security", "audit", "injection"} else path.parts[-3] if len(path.parts) >= 3 else "unknown"
        for lang in langs:
            for role, key in (("source", "pattern-sources"), ("sink", "pattern-sinks")):
                if key not in text:
                    continue
                rows.append(
                    {
                        "lang": lang,
                        "library": str(lib).lower(),
                        "role": role,
                        "cwe": [cwe],
                        "api": f"semgrep:{path.stem}:{role}",
                        "api_norm": f"semgrep:{path.stem}:{role}",
                        "pattern": None,  # filled later only if concrete patterns parsed
                        "segment": path.stem,
                        "fqn": path.stem,
                        "origin": "research-semgrep",
                        "repo": "semgrep-rules",
                        "rule_id": path.stem,
                        "severity": "warning",
                        "tool": "semgrep-rules",
                        "file": str(path),
                        "line": None,
                        "_raw_yaml": True,
                    }
                )
        return

    for rule in data.get("rules") or []:
        if not isinstance(rule, dict):
            continue
        meta = rule.get("metadata") or {}
        cwe = primary_cwe(meta.get("cwe") if isinstance(meta.get("cwe"), list) else [meta["cwe"]] if meta.get("cwe") else [])
        if not cwe:
            continue
        langs = [norm_lang(x) for x in (rule.get("languages") or [])]
        langs = [x for x in langs if x]
        if not langs:
            continue
        lib = (
            meta.get("library")
            or meta.get("framework")
            or meta.get("technology")
            or path.parent.name
        )
        if isinstance(lib, list):
            lib = lib[0] if lib else "unknown"
        lib = str(lib).lower().replace(" ", "-")

        for role, key in (("source", "pattern-sources"), ("sink", "pattern-sinks")):
            specs = rule.get(key) or []
            patterns = _collect_patterns(specs)
            if not patterns:
                continue
            for lang in langs:
                for pat in patterns[:8]:  # cap per rule
                    api = guess_api_from_segment(pat) or pat[:80]
                    rows.append(
                        {
                            "lang": lang,
                            "library": lib,
                            "role": role,
                            "cwe": [cwe],
                            "api": api,
                            "api_norm": api.lower(),
                            "pattern": pat if len(pat) < 180 else pattern_from_api(api, pat),
                            "segment": pat[:200],
                            "fqn": api,
                            "origin": "research-semgrep",
                            "repo": "semgrep-rules",
                            "rule_id": rule.get("id"),
                            "severity": str(rule.get("severity") or "WARNING").lower(),
                            "tool": "semgrep-rules",
                            "file": str(path),
                            "line": None,
                        }
                    )


def _collect_patterns(specs: Any) -> list[str]:
    found: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if "pattern" in node and isinstance(node["pattern"], str):
                found.append(node["pattern"].strip())
            if "pattern-regex" in node and isinstance(node["pattern-regex"], str):
                # skip regex-only for search pattern emission
                pass
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(specs)
    # Prefer short call-like patterns
    scored = sorted(found, key=lambda s: (0 if "(" in s else 1, len(s)))
    return scored


def dedupe_apis(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets: dict[tuple, dict[str, Any]] = {}
    for row in rows:
        if row.get("_raw_yaml") and not row.get("pattern"):
            # skip unusable placeholder rows
            continue
        lang = row["lang"]
        cwe = primary_cwe(row.get("cwe") or []) or "CWE-0"
        role = row.get("role") or "sink"
        library = row.get("library") or "unknown"
        api_norm = (row.get("api_norm") or row.get("api") or "").lower()
        pattern = row.get("pattern") or ""
        key = (lang, cwe, role, library, api_norm or pattern.lower())
        if key not in buckets:
            item = dict(row)
            item["cwe"] = [cwe]
            item["count"] = 1
            item["example_repos"] = []
            if row.get("repo"):
                item["example_repos"] = [row["repo"]]
            buckets[key] = item
        else:
            buckets[key]["count"] += 1
            repo = row.get("repo")
            if repo and repo not in buckets[key]["example_repos"]:
                buckets[key]["example_repos"].append(repo)
            # prefer research patterns / fqn-richer
            if row.get("origin", "").startswith("research") and not buckets[key].get("origin", "").startswith("research"):
                buckets[key]["pattern"] = row.get("pattern") or buckets[key].get("pattern")
                buckets[key]["fqn"] = row.get("fqn") or buckets[key].get("fqn")
                buckets[key]["origin"] = row.get("origin")
            elif row.get("fqn") and len(str(row.get("fqn"))) > len(str(buckets[key].get("fqn") or "")):
                buckets[key]["fqn"] = row["fqn"]
    return sorted(buckets.values(), key=lambda r: (r["lang"], r["library"], r["cwe"][0], r["role"], r.get("api_norm") or ""))


def build_work_map(manifest: dict) -> dict[str, Path]:
    mapping: dict[str, Path] = {}
    for entry in manifest.get("repos", []):
        p = Path(entry["path"])
        if not p.is_absolute():
            p = REPO_ROOT / p
        mapping[entry["name"]] = p
    # existing corpus work roots
    work_root = REPO_ROOT / manifest.get("existing_snyk_corpus", {}).get("work_root", "work/corpus-repos")
    if work_root.exists():
        for d in work_root.iterdir():
            if d.is_dir():
                mapping.setdefault(d.name, d)
    return mapping


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        default=str(REPO_ROOT / "config" / "scan-manifest.json"),
    )
    parser.add_argument(
        "--flows-out",
        default=str(REPO_ROOT / "packs" / "nontaint" / "catalog" / "flows.jsonl"),
    )
    parser.add_argument(
        "--apis-out",
        default=str(REPO_ROOT / "packs" / "nontaint" / "catalog" / "apis.jsonl"),
    )
    parser.add_argument("--skip-semgrep-mine", action="store_true")
    args = parser.parse_args()

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    all_flows: list[dict] = []
    all_apis: list[dict] = []

    # 1) Existing corpus.jsonl
    corpus = REPO_ROOT / "outputs" / "corpus" / "corpus.jsonl"
    if corpus.exists():
        print(f"Load existing corpus {corpus}", file=sys.stderr)
        flows, apis = extract_existing_corpus(corpus)
        all_flows.extend(flows)
        all_apis.extend(apis)
        print(f"  flows={len(flows)} api-rows={len(apis)}", file=sys.stderr)

    # 2) Local SARIF extractions
    local_dir = REPO_ROOT / manifest.get("snyk_output_dir", "work/sarif/local")
    work_map = build_work_map(manifest)
    if local_dir.exists():
        print(f"Extract local SARIFs in {local_dir}", file=sys.stderr)
        local_flows = extract_local_sarifs(local_dir, work_map)
        all_flows.extend(local_flows)
        for f in local_flows:
            all_apis.extend(flow_to_api_rows(f, origin="mined-local"))
        print(f"  local_flows={len(local_flows)}", file=sys.stderr)

    # 3) Also extract any SARIF still under outputs/corpus/snyk if corpus.jsonl missing pieces
    # (already covered by corpus.jsonl when present)

    # 4) Research builtins
    builtins_path = REPO_ROOT / manifest.get("external_research", {}).get(
        "builtins", "config/research-builtins.json"
    )
    research_rows = load_research_builtins(builtins_path)
    all_apis.extend(research_rows)
    print(f"Research builtins={len(research_rows)}", file=sys.stderr)

    # 5) Semgrep rules mine
    if not args.skip_semgrep_mine:
        paths = manifest.get("external_research", {}).get("semgrep_rules_paths", [])
        print(f"Mine semgrep-rules from {paths}", file=sys.stderr)
        sg = mine_semgrep_rules(paths)
        all_apis.extend(sg)
        print(f"  semgrep api-rows={len(sg)}", file=sys.stderr)

    deduped = dedupe_apis(all_apis)
    n_flows = write_jsonl(Path(args.flows_out), all_flows)
    n_apis = write_jsonl(Path(args.apis_out), deduped)
    print(f"Wrote {n_flows} flows → {args.flows_out}", file=sys.stderr)
    print(f"Wrote {n_apis} apis → {args.apis_out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
