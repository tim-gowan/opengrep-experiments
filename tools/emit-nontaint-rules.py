#!/usr/bin/env python3
"""Emit non-taint (mode: search) Opengrep rules — one YAML per CWE × library × role."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]

CWE_TITLES = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting",
    "CWE-89": "SQL Injection",
    "CWE-94": "Code Injection",
    "CWE-120": "Classic Buffer Overflow",
    "CWE-134": "Use of Externally-Controlled Format String",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-918": "Server-Side Request Forgery",
}

SKIP_LIBRARIES = {"unknown"}
MIN_PATTERN_LEN = 3
MAX_PATTERNS_PER_RULE = 24

# Patterns that are too broad for search-mode alone
BLOCKLIST_PATTERNS = {
    "$OBJ.(...)",
    "$OBJ.$METHOD(...)",
    "...",
    "$X",
    "$INPUT",
}


def slug(s: str) -> str:
    s = s.strip().lower()
    s = s.replace("::", "--").replace("/", "-")
    s = re.sub(r"[^a-z0-9._+-]+", "-", s)
    return s.strip("-._") or "unknown"


def cwe_id(cwes: list[str]) -> str:
    for c in cwes:
        m = re.search(r"CWE-(\d+)", str(c), re.I)
        if m:
            return f"CWE-{m.group(1)}"
    return "CWE-0"


def cwe_num(cwe: str) -> str:
    m = re.search(r"(\d+)", cwe)
    return m.group(1) if m else "0"


def cwe_label(cwe: str) -> str:
    title = CWE_TITLES.get(cwe, "")
    return f"{cwe}: {title}" if title else cwe


def load_apis(path: Path) -> list[dict[str, Any]]:
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def valid_pattern(pat: str | None) -> bool:
    if not pat or not isinstance(pat, str):
        return False
    pat = pat.strip()
    if len(pat) < MIN_PATTERN_LEN:
        return False
    if pat in BLOCKLIST_PATTERNS:
        return False
    if pat.count("\n") > 6:
        return False
    # reject pure metavariable
    if re.fullmatch(r"\$[A-Z_][A-Z0-9_]*", pat):
        return False
    # Reject long prose / quoted secret messages mistaken for APIs
    if len(pat) > 120 and " " in pat and "(" not in pat:
        return False
    if pat.startswith("'") or pat.startswith('"'):
        return False
    # C# attribute forms like [FromQuery] $T $NAME are not valid standalone patterns
    if pat.startswith("["):
        return False
    # Allow Java/TS annotations @Name / @Name(...) but reject @Name $T $NAME forms
    if pat.startswith("@"):
        if re.match(r"^@[A-Za-z_][\w]*(\(.*\))?$", pat):
            return True
        return False
    # Ellipsis-only or bare punctuation
    if re.fullmatch(r"[\.\(\)\s]+", pat):
        return False
    # Reject patterns that are only a metavar call with no concrete name
    if re.fullmatch(r"\$[A-Z_][A-Z0-9_]*\(\.\.\.\)", pat):
        return False
    return True


def yaml_escape(s: str) -> str:
    if "\n" in s or s.startswith(" ") or s.endswith(" ") or any(c in s for c in ":{}[]#&*!|>'\"%@`"):
        # block scalar for multiline; otherwise quoted
        if "\n" in s:
            indented = "\n".join("      " + line for line in s.splitlines())
            return f"|\n{indented}"
        return json.dumps(s)
    return s


def emit_rule_yaml(
    *,
    rule_id: str,
    lang: str,
    library: str,
    cwe: str,
    role: str,
    patterns: list[str],
    origin: str,
    confidence: str,
) -> str:
    langs = [lang]
    if lang == "javascript":
        langs = ["javascript", "typescript"]
    elif lang == "typescript":
        langs = ["typescript", "javascript"]
    elif lang == "c":
        langs = ["c"]
    elif lang == "cpp":
        langs = ["cpp"]

    finding = role
    severity = "ERROR" if role == "sink" else "WARNING"
    message = (
        f"{cwe_label(cwe)} {role} API in library '{library}'"
    )

    # unique patterns preserving order
    seen = set()
    uniq = []
    for p in patterns:
        key = p.strip()
        if key in seen or not valid_pattern(key):
            continue
        seen.add(key)
        uniq.append(key)
        if len(uniq) >= MAX_PATTERNS_PER_RULE:
            break
    if not uniq:
        return ""

    pattern_lines = []
    for p in uniq:
        esc = yaml_escape(p)
        if esc.startswith("|"):
            pattern_lines.append(f"          - pattern: {esc}")
        else:
            pattern_lines.append(f"          - pattern: {esc}")

    lang_yaml = ", ".join(langs)
    origins = origin
    body = f"""rules:
  - id: {rule_id}
    languages: [{lang_yaml}]
    message: {json.dumps(message)}
    severity: {severity}
    metadata:
      cwe:
        - {json.dumps(cwe_label(cwe))}
      library: {json.dumps(library)}
      finding_type: {finding}
      category: security
      origin: {json.dumps(origins)}
      confidence: {json.dumps(confidence)}
      technology:
        - {json.dumps(library)}
    patterns:
      - pattern-either:
{chr(10).join(pattern_lines)}
"""
    return body


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apis",
        default=str(REPO_ROOT / "packs" / "nontaint" / "catalog" / "apis.jsonl"),
    )
    parser.add_argument(
        "--out-root",
        default=str(REPO_ROOT / "packs" / "nontaint"),
    )
    parser.add_argument("--clean", action="store_true", help="Remove previously emitted yml under sources/sinks")
    args = parser.parse_args()

    apis_path = Path(args.apis)
    if not apis_path.exists():
        print(f"Missing {apis_path}; run build-catalog.py first", file=sys.stderr)
        return 1

    out_root = Path(args.out_root)
    sources_root = out_root / "sources"
    sinks_root = out_root / "sinks"

    if args.clean:
        for root in (sources_root, sinks_root):
            if root.exists():
                for yml in root.rglob("*.yml"):
                    yml.unlink()

    rows = load_apis(apis_path)
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for row in rows:
        lang = row.get("lang")
        library = row.get("library") or "unknown"
        role = row.get("role") or "sink"
        cwe = cwe_id(row.get("cwe") or [])
        if not lang or cwe == "CWE-0":
            continue
        if library in SKIP_LIBRARIES and row.get("origin") == "mined":
            # keep research unknown? skip mined unknown
            continue
        if library in SKIP_LIBRARIES:
            continue
        groups[(lang, library, cwe, role)].append(row)

    written = 0
    skipped = 0
    for (lang, library, cwe, role), items in sorted(groups.items()):
        patterns = []
        origins = set()
        for it in items:
            if it.get("pattern"):
                patterns.append(it["pattern"])
            elif it.get("api"):
                patterns.append(it["api"] if "(" in str(it["api"]) else f"{it['api']}(...)")
            origins.add(it.get("origin") or "mined")
        # confidence: research-only high; mixed medium; mined-only low-medium
        if origins <= {"research", "research-builtins"} or "research" in {o.split("-")[0] for o in origins}:
            if all(str(o).startswith("research") for o in origins):
                confidence = "high"
            else:
                confidence = "medium"
        else:
            confidence = "low"

        lib_slug = slug(library)
        rule_id = f"{lang}.{lib_slug}.cwe-{cwe_num(cwe)}.{role}"
        yaml_text = emit_rule_yaml(
            rule_id=rule_id,
            lang=lang,
            library=library,
            cwe=cwe,
            role=role,
            patterns=patterns,
            origin=",".join(sorted(origins)),
            confidence=confidence,
        )
        if not yaml_text:
            skipped += 1
            continue
        role_root = sources_root if role == "source" else sinks_root
        out_path = role_root / lang / lib_slug / f"cwe-{cwe_num(cwe)}.yml"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(yaml_text, encoding="utf-8")
        written += 1

    print(f"Wrote {written} rules ({skipped} skipped empty) under {out_root}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
