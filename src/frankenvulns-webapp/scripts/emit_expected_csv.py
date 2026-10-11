#!/usr/bin/env python3
"""Locate #FVULN-* markers and write expected-findings.csv (SARIF region columns)."""

from __future__ import annotations

import csv
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "expected-findings.csv"
EXPLOITS = ROOT / "exploits"

META: dict[str, dict[str, str]] = {
    "FVULN-a101sql1": {
        "cwe": "CWE-89",
        "finding": "SQL injection via analyst Jinja SQL template",
    },
    "FVULN-a102xss1": {
        "cwe": "CWE-79",
        "finding": "Reflected XSS via |safe in profile template",
    },
    "FVULN-a103env1": {
        "cwe": "CWE-798",
        "finding": "Credential material in .env",
    },
    "FVULN-a105sqlm": {
        "cwe": "CWE-89",
        "finding": "Dynamic SQL procedure and PUBLIC grants in migration",
    },
    "FVULN-a107dock": {
        "cwe": "CWE-798",
        "finding": "Deploy token baked into image ENV",
    },
    "FVULN-a108json": {
        "cwe": "CWE-16",
        "finding": "Runtime JSON disables admin auth and selects debug payment processor",
    },
    "FVULN-a109gql1": {
        "cwe": "CWE-862",
        "finding": "Admin GraphQL field without auth directive",
    },
    "FVULN-a110ngx1": {
        "cwe": "CWE-306",
        "finding": "Nginx admin location without access control",
    },
    "FVULN-a112bigc": {
        "cwe": "CWE-78",
        "finding": "Command sink in oversized generated module",
    },
    "FVULN-a113bign": {
        "cwe": "CWE-798",
        "finding": "Secret-like key in oversized generated blob",
    },
    "FVULN-a114yaml": {
        "cwe": "CWE-250",
        "finding": "Helm values set privileged container",
    },
    "FVULN-a115onel": {
        "cwe": "CWE-798",
        "finding": "One-line TOML password",
    },
    "FVULN-a116min1": {
        "cwe": "CWE-79",
        "finding": "DOM XSS in minified first-party pack",
    },
    "FVULN-a117lib1": {
        "cwe": "CWE-79",
        "finding": "DOM XSS in legacy client order note renderer",
    },
    "FVULN-a118vend": {
        "cwe": "CWE-78",
        "finding": "Command execution under third_party/",
    },
    "FVULN-b125cls5": {
        "cwe": "CWE-284",
        "finding": "Report helper defaults disable_auth to true",
    },
    "FVULN-b126gap5": {
        "cwe": "CWE-284",
        "finding": "Unauthenticated export flag enabled by default",
    },
    "FVULN-b127stat": {
        "cwe": "CWE-89",
        "finding": "Always-true SQL constant used for status export",
    },
    "FVULN-b128reg1": {
        "cwe": "CWE-749",
        "finding": "Module registry binding (not a vulnerability)",
    },
    "FVULN-b130dec1": {
        "cwe": "CWE-352",
        "finding": "Price update marked csrf_exempt",
    },
    "FVULN-b131sani": {
        "cwe": "CWE-89",
        "finding": "SQL injection in finance export (scrub discarded)",
    },
    "FVULN-b132tmpl": {
        "cwe": "CWE-89",
        "finding": "User fragment joined into legacy report SQL",
    },
    "FVULN-c053dflt": {
        "cwe": "CWE-798",
        "finding": "Hardcoded fallback admin bearer",
    },
    "FVULN-c133wrap": {
        "cwe": "CWE-89",
        "finding": "SQL injection after order lookup wrappers",
    },
    "FVULN-c134fact": {
        "cwe": "CWE-78",
        "finding": "Shell export writer",
    },
    "FVULN-c135init": {
        "cwe": "CWE-532",
        "finding": "API token written to logs from constructor",
    },
    "FVULN-c136refl": {
        "cwe": "CWE-78",
        "finding": "Plugin handler runs shell command",
    },
    "FVULN-c137dyni": {
        "cwe": "CWE-94",
        "finding": "Request-controlled importlib.import_module",
    },
    "FVULN-c137sink": {
        "cwe": "CWE-78",
        "finding": "Unsafe plugin runs payload in shell",
    },
    "FVULN-c138di01": {
        "cwe": "CWE-78",
        "finding": "Debug payment processor shells out with PAN",
    },
    "FVULN-c139intf": {
        "cwe": "CWE-918",
        "finding": "Webhook notifier passes caller URL to curl",
    },
    "FVULN-c140meta": {
        "cwe": "CWE-78",
        "finding": "Metaprogrammed /rpc/diag runs shell command",
    },
    "FVULN-c141cb01": {
        "cwe": "CWE-78",
        "finding": "Registered hook command executed with shell",
    },
    "FVULN-c142bus1": {
        "cwe": "CWE-78",
        "finding": "Event subscriber shells out with event detail",
    },
    "FVULN-c143que1": {
        "cwe": "CWE-78",
        "finding": "Queue worker executes job command",
    },
    "FVULN-c144sch1": {
        "cwe": "CWE-78",
        "finding": "Scheduler executes command stored in SQLite",
    },
    "FVULN-c145so01": {
        "cwe": "CWE-79",
        "finding": "Stored note rendered as raw HTML",
    },
    "FVULN-c146cach": {
        "cwe": "CWE-89",
        "finding": "Cached string executed as SQL",
    },
    "FVULN-c147b2b1": {
        "cwe": "CWE-79",
        "finding": "Admin echo reflects browser HTML",
    },
    "FVULN-c147b2b2": {
        "cwe": "CWE-79",
        "finding": "Browser client posts HTML fragment (source)",
    },
    "FVULN-c147b2b3": {
        "cwe": "CWE-79",
        "finding": "TypeScript client posts HTML fragment (source)",
    },
    "FVULN-c148http": {
        "cwe": "CWE-78",
        "finding": "Relay service runs posted hook in shell",
    },
    "FVULN-c149tmpl": {
        "cwe": "CWE-89",
        "finding": "SQL injection in included Jinja report partial",
    },
    "FVULN-d151rte1": {
        "cwe": "CWE-284",
        "finding": "Admin impersonation (auth-gated)",
    },
}

MARKER_RE = re.compile(r"#FVULN-[A-Za-z0-9]+")


def iter_files() -> list[Path]:
    skip_dirs = {".git", "__pycache__", "node_modules", ".venv", "venv", "scripts", "exploits"}
    allowed_suffixes = {
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".html",
        ".jinja",
        ".jinja2",
        ".sql",
        ".graphql",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".site",
    }
    allowed_names = {"Dockerfile", ".env", "docker-compose.yml"}
    files: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in skip_dirs for part in path.parts):
            continue
        if path.name == "expected-findings.csv":
            continue
        if path.suffix.lower() in allowed_suffixes or path.name in allowed_names:
            files.append(path)
    return sorted(files)


def main() -> None:
    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for path in iter_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            for match in MARKER_RE.finditer(line):
                fid = match.group(0)[1:]
                if fid in seen:
                    continue
                seen.add(fid)
                meta = META.get(
                    fid,
                    {
                        "cwe": "CWE-693",
                        "finding": "Unregistered fixture marker",
                    },
                )
                doc = EXPLOITS / f"{fid}.md"
                rows.append(
                    {
                        "id": fid,
                        "expected_cwe": meta["cwe"],
                        "expected_finding": meta["finding"],
                        "file_path": path.relative_to(ROOT).as_posix(),
                        "startLine": str(lineno),
                        "startColumn": str(match.start() + 1),
                        "endLine": str(lineno),
                        "endColumn": str(match.end() + 1),
                        "exploit_doc": doc.relative_to(ROOT).as_posix() if doc.is_file() else "",
                    }
                )

    rows.sort(key=lambda row: row["id"])
    fieldnames = [
        "id",
        "expected_cwe",
        "expected_finding",
        "file_path",
        "startLine",
        "startColumn",
        "endLine",
        "endColumn",
        "exploit_doc",
    ]
    with OUT.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    missing = sorted(set(META) - seen)
    print(f"Wrote {len(rows)} rows to {OUT}")
    if missing:
        print("META without markers:", ", ".join(missing))


if __name__ == "__main__":
    main()
