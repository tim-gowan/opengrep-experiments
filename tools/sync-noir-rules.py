#!/usr/bin/env python3
"""Sync OWASP Noir detector rules into Opengrep source rules.

Reads sibling (or --noir-path) ``src/detector/rules/*.yml`` and emits:

    packs/noir/sources/<language>/<framework>/detect.yml

Classification mirrors nontaint packs: language + framework folder, one
detect rule per Noir technology key (attack-surface / framework inventory
sources for stitching and pack selection).
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_NOIR = REPO_ROOT.parent / "noir"
DEFAULT_OUT = REPO_ROOT / "packs" / "noir"

# Noir YAML stem → opengrep languages[] (generic when unsupported)
OPENGREP_LANG: dict[str, list[str]] = {
    "apex": ["generic"],
    "asp": ["generic"],
    "c": ["c"],
    "cfml": ["generic"],
    "clojure": ["clojure"],
    "cpp": ["cpp"],
    "crystal": ["generic"],
    "csharp": ["csharp"],
    "dart": ["generic"],
    "elixir": ["elixir"],
    "erlang": ["generic"],
    "fsharp": ["generic"],
    "gleam": ["generic"],
    "go": ["go"],
    "groovy": ["generic"],
    "haskell": ["generic"],
    "java": ["java"],
    "javascript": ["javascript"],
    "kotlin": ["kotlin"],
    "lua": ["lua"],
    "perl": ["generic"],
    "php": ["php"],
    "python": ["python"],
    "r": ["generic"],
    "ruby": ["ruby"],
    "rust": ["rust"],
    "scala": ["scala"],
    "swift": ["swift"],
    "typescript": ["typescript"],
    "vb": ["generic"],
    "zig": ["generic"],
}

# Filename/gate selectors — not content patterns
SKIP_OPS = {
    "files",
    "gate",
}

# Manifest / import helpers → approximate with pattern-regex on the marker text
DEP_OPS = {
    "javascript_import",
    "json_path",
    "go_dependency",
    "go_mod_dependency",
    "cargo_dependency",
    "ruby_dependency",
    "composer_dependency",
    "package_json_or_ts_import",
}


def die(msg: str, code: int = 1) -> None:
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(code)


def load_yaml() -> Any:
    try:
        import yaml  # type: ignore
    except ImportError:
        die("PyYAML required — run: uv run --with pyyaml python tools/sync-noir-rules.py ...")
    return yaml


def slug(s: str) -> str:
    s = s.strip().lower().replace("_", "-").replace(" ", "-")
    s = re.sub(r"[^a-z0-9.+-]+", "-", s)
    return s.strip("-.") or "unknown"


def framework_from_key(key: str, language: str) -> str:
    prefix = f"{language}_"
    rest = key[len(prefix) :] if key.startswith(prefix) else key
    return slug(rest)


def git_head(repo: Path) -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return out.strip()
    except (subprocess.CalledProcessError, FileNotFoundError, OSError):
        return None


def git_pull(repo: Path) -> None:
    subprocess.check_call(["git", "-C", str(repo), "pull", "--ff-only"])


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def yaml_escape(s: str) -> str:
    """Single-quoted YAML scalar; double single-quotes inside."""
    return "'" + s.replace("'", "''") + "'"


def convert_dependency(op: str, val: Any) -> dict[str, Any] | None:
    """Approximate Noir manifest/import matchers as content regexes."""
    if op == "package_json_or_ts_import" and isinstance(val, dict):
        parts: list[dict[str, Any]] = []
        for key in ("package", "import"):
            raw = val.get(key)
            if raw is None:
                continue
            for item in as_list(raw):
                s = str(item)
                if s:
                    # package names are literals; import may already be regex
                    pat = s if key == "import" else re.escape(s)
                    parts.append({"pattern-regex": pat})
        if not parts:
            return None
        return parts[0] if len(parts) == 1 else {"pattern-either": parts}

    if op == "json_path":
        # Path of keys — match last key segment as a cheap inventory signal
        keys = as_list(val)
        flat: list[str] = []
        for k in keys:
            if isinstance(k, list):
                flat.extend(str(x) for x in k)
            else:
                flat.append(str(k))
        flat = [x for x in flat if x]
        if not flat:
            return None
        alts = [{"pattern-regex": re.escape(x)} for x in flat]
        return alts[0] if len(alts) == 1 else {"pattern-either": alts}

    alts = []
    for item in as_list(val):
        s = str(item)
        if not s:
            continue
        # go_dependency values are already regexes; crate/gem/composer names are literals
        if op in {"go_dependency", "javascript_import"}:
            alts.append({"pattern-regex": s})
        else:
            alts.append({"pattern-regex": re.escape(s)})
    if not alts:
        return None
    return alts[0] if len(alts) == 1 else {"pattern-either": alts}


def convert_condition(node: Any) -> dict[str, Any] | None:
    """Noir match condition → Opengrep pattern fragment dict.

    Returns None when the branch cannot be represented.
    """
    if not isinstance(node, dict) or not node:
        return None

    if len(node) != 1:
        # Implicit all of sibling keys (Noir allows multi-key maps as AND)
        parts = []
        for k, v in node.items():
            frag = convert_condition({k: v})
            if frag is not None:
                parts.append(frag)
        if not parts:
            return None
        if len(parts) == 1:
            return parts[0]
        return {"patterns": parts}

    op, val = next(iter(node.items()))

    if op in SKIP_OPS:
        return None

    if op in DEP_OPS:
        return convert_dependency(op, val)

    if op == "contains":
        alts = [str(x) for x in as_list(val) if str(x)]
        if not alts:
            return None
        if len(alts) == 1:
            return {"pattern-regex": re.escape(alts[0])}
        return {
            "pattern-either": [{"pattern-regex": re.escape(a)} for a in alts],
        }

    if op == "regex":
        alts = [str(x) for x in as_list(val) if str(x)]
        if not alts:
            return None
        if len(alts) == 1:
            return {"pattern-regex": alts[0]}
        return {"pattern-either": [{"pattern-regex": a} for a in alts]}

    if op == "all":
        parts = []
        for child in as_list(val):
            frag = convert_condition(child)
            if frag is not None:
                parts.append(frag)
        if not parts:
            return None
        if len(parts) == 1:
            return parts[0]
        return {"patterns": parts}

    if op == "any":
        parts = []
        for child in as_list(val):
            frag = convert_condition(child)
            if frag is not None:
                parts.append(frag)
        if not parts:
            return None
        if len(parts) == 1:
            return parts[0]
        return {"pattern-either": parts}

    if op == "not":
        # Opengrep pattern-not needs a sibling positive pattern; skip alone.
        return None

    return None


def emit_pattern_tree(node: dict[str, Any], indent: int) -> list[str]:
    """Serialize a pattern fragment to YAML lines (list item content)."""
    pad = " " * indent
    lines: list[str] = []

    if "pattern-regex" in node and len(node) == 1:
        lines.append(f"{pad}- pattern-regex: {yaml_escape(node['pattern-regex'])}")
        return lines

    if "patterns" in node:
        lines.append(f"{pad}- patterns:")
        for child in node["patterns"]:
            lines.extend(emit_nested(child, indent + 4))
        return lines

    if "pattern-either" in node:
        lines.append(f"{pad}- pattern-either:")
        for child in node["pattern-either"]:
            lines.extend(emit_nested(child, indent + 4))
        return lines

    # Fallback: unknown shape
    for k, v in node.items():
        if isinstance(v, str):
            lines.append(f"{pad}- {k}: {yaml_escape(v)}")
        else:
            lines.append(f"{pad}- {k}: {v!r}")
    return lines


def emit_nested(node: dict[str, Any], indent: int) -> list[str]:
    """Emit a nested pattern object as a list item under patterns/pattern-either."""
    pad = " " * indent
    if "pattern-regex" in node and len(node) == 1:
        return [f"{pad}- pattern-regex: {yaml_escape(node['pattern-regex'])}"]

    if "patterns" in node:
        out = [f"{pad}- patterns:"]
        for child in node["patterns"]:
            out.extend(emit_nested(child, indent + 4))
        return out

    if "pattern-either" in node:
        out = [f"{pad}- pattern-either:"]
        for child in node["pattern-either"]:
            out.extend(emit_nested(child, indent + 4))
        return out

    return [f"{pad}- {node!r}"]


def wrap_top_level(frag: dict[str, Any]) -> list[str]:
    """Top-level rule body under `patterns:` (always a list of conjuncts)."""
    if "patterns" in frag and "pattern-either" not in frag and "pattern-regex" not in frag:
        # Already an AND list — emit children directly under patterns:
        lines = ["  patterns:"]
        for child in frag["patterns"]:
            lines.extend(emit_nested(child, 4))
        return lines

    # Single fragment → one-element patterns list
    lines = ["  patterns:"]
    lines.extend(emit_nested(frag, 4))
    return lines


def render_rule(
    *,
    rule_id: str,
    language: str,
    framework: str,
    noir_key: str,
    noir_label: str,
    og_langs: list[str],
    frag: dict[str, Any],
    noir_commit: str | None,
) -> str:
    langs_yaml = ", ".join(og_langs)
    body = "\n".join(wrap_top_level(frag))
    commit_line = f"\n    noir_commit: {noir_commit}" if noir_commit else ""
    return f"""\
# Generated by tools/sync-noir-rules.py — do not edit by hand.
# Source: OWASP Noir detector key `{noir_key}` ({noir_label})
rules:
- id: {rule_id}
  message: >-
    Noir framework inventory source: detected {framework} ({noir_key})
    markers. Use as an attack-surface / entrypoint gate for stitching.
  severity: INFO
  languages: [{langs_yaml}]
  metadata:
    category: security
    subcategory:
    - audit
    finding_type: source
    origin: owasp-noir
    noir_key: {noir_key}
    noir_label: {noir_label}
    library: {framework}
    technology:
    - {framework}
    confidence: MEDIUM{commit_line}
{body}
"""


def sync(
    noir_path: Path,
    out_root: Path,
    *,
    clean: bool,
    pull: bool,
) -> dict[str, Any]:
    yaml = load_yaml()
    rules_dir = noir_path / "src" / "detector" / "rules"
    if not rules_dir.is_dir():
        die(f"Noir detector rules not found: {rules_dir}")

    if pull:
        print(f"git pull --ff-only in {noir_path}")
        git_pull(noir_path)

    commit = git_head(noir_path)
    sources = out_root / "sources"
    if clean and sources.exists():
        shutil.rmtree(sources)
    sources.mkdir(parents=True, exist_ok=True)

    written = 0
    skipped = 0
    entries: list[dict[str, Any]] = []

    for path in sorted(rules_dir.glob("*.yml")):
        language = path.stem.lower()
        og_langs = OPENGREP_LANG.get(language, ["generic"])
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            continue

        for label, node in data.items():
            if not isinstance(node, dict):
                continue
            key = str(node.get("key") or "")
            if not key:
                skipped += 1
                continue
            match = node.get("match")
            frag = convert_condition(match) if match is not None else None
            if frag is None:
                print(f"skip (no convertible match): {key}")
                skipped += 1
                continue

            framework = framework_from_key(key, language)
            dest_dir = sources / language / framework
            dest_dir.mkdir(parents=True, exist_ok=True)
            rule_id = f"noir.{language}.{framework}.detect"
            text = render_rule(
                rule_id=rule_id,
                language=language,
                framework=framework,
                noir_key=key,
                noir_label=str(label),
                og_langs=og_langs,
                frag=frag,
                noir_commit=commit,
            )
            dest = dest_dir / "detect.yml"
            dest.write_text(text, encoding="utf-8", newline="\n")
            written += 1
            entries.append(
                {
                    "id": rule_id,
                    "language": language,
                    "framework": framework,
                    "noir_key": key,
                    "path": str(dest.relative_to(out_root)).replace("\\", "/"),
                }
            )

    manifest = {
        "origin": "owasp-noir/noir",
        "noir_path": str(noir_path),
        "noir_commit": commit,
        "rule_count": written,
        "skipped": skipped,
        "layout": "sources/<language>/<framework>/detect.yml",
        "rules": entries,
    }
    (out_root / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    readme = out_root / "README.md"
    readme.write_text(
        f"""\
# Noir → Opengrep source pack

Generated from [OWASP Noir](https://github.com/owasp-noir/noir) detector YAML
(`src/detector/rules/*.yml`) by `tools/sync-noir-rules.py`.

## Layout

```
packs/noir/
  sources/<language>/<framework>/detect.yml
  manifest.json
```

Each `detect.yml` is a search-mode inventory/source gate for that framework
(Noir technology key). Paths classify under **sources/<language>/<framework>**.

Noir commit: `{commit or "unknown"}`  
Rules written: **{written}** (skipped: {skipped})

## Sync

```bash
# Sibling clone expected at ../noir (or G:/GitHub/noir)
uv run --with pyyaml python tools/sync-noir-rules.py --pull --clean
```

## Consume

```bash
opengrep --config packs/noir/sources/python/flask <target>
opengrep --config packs/noir/sources <target>
```
""",
        encoding="utf-8",
        newline="\n",
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--noir-path",
        type=Path,
        default=DEFAULT_NOIR,
        help=f"Path to owasp-noir/noir checkout (default: {DEFAULT_NOIR})",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=DEFAULT_OUT,
        help=f"Output pack root (default: {DEFAULT_OUT})",
    )
    parser.add_argument(
        "--pull",
        action="store_true",
        help="git pull --ff-only in the Noir checkout before sync",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Remove packs/noir/sources before writing",
    )
    parser.add_argument(
        "--clone-if-missing",
        action="store_true",
        help="Clone https://github.com/owasp-noir/noir when --noir-path is absent",
    )
    args = parser.parse_args(argv)

    noir_path = args.noir_path.resolve()
    if not noir_path.exists():
        if args.clone_if_missing:
            noir_path.parent.mkdir(parents=True, exist_ok=True)
            print(f"cloning owasp-noir/noir → {noir_path}")
            subprocess.check_call(
                ["git", "clone", "https://github.com/owasp-noir/noir.git", str(noir_path)]
            )
        else:
            die(f"Noir path missing: {noir_path} (pass --clone-if-missing or clone manually)")

    manifest = sync(noir_path, args.out.resolve(), clean=args.clean, pull=args.pull)
    print(
        f"wrote {manifest['rule_count']} rules "
        f"(skipped {manifest['skipped']}) → {args.out / 'sources'} "
        f"[noir@{manifest.get('noir_commit') or '?'}]"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
