# Non-taint source / sink rules

Search-mode Opengrep rules (`mode: search`) mined from Snyk SARIF codeFlows and external research.
Separate from the holocron taint pack in `.opengrep-rules/`.

## Layout

```
packs/nontaint/
  catalog/
    flows.jsonl   # regenerable evidence (gitignored)
    apis.jsonl    # regenerable API rollup (gitignored)
  sources/<lang>/<library>/cwe-<nnn>.yml
  sinks/<lang>/<library>/cwe-<nnn>.yml
```

One YAML file per **CWE × library × role** (source or sink). Languages: python, javascript,
typescript, java, csharp, rust, go, c, cpp (LAI inventory + C/C++).

Reviewed **role** source rules used by Entmoot dogfood seeding (no CWE in the
filename; `metadata.origin: entmoot-dogfood`) also live here:

- `sources/javascript/express/http-request.yml`
- `sources/python/django/http-request.yml`
- `sources/python/django-rest-framework/http-request.yml`

## Consume

```bash
# Full pack (can be slow on large trees)
opengrep --config packs/nontaint/sinks --config packs/nontaint/sources <target>

# Focused libraries (recommended)
opengrep \
  --config packs/nontaint/sources/java/javax.servlet \
  --config packs/nontaint/sinks/java/javax.servlet \
  --config packs/nontaint/sinks/java/java.lang \
  <target>
```

No `--taint-intrafile` required.

## Rebuild

```bash
# 1) Copy config/scan-manifest.example.json → config/scan-manifest.json and set local paths
python tools/scan_local_snyk.py --manifest config/scan-manifest.json

# 2) Build catalog from SARIF + research builtins + semgrep-rules scrape
python tools/build-catalog.py

# 3) Emit rules
python tools/emit-nontaint-rules.py --clean

# 4) Validate / prune invalid patterns
python tools/validate-nontaint-rules.py --delete-invalid
```

## Provenance

| Source | Role |
|--------|------|
| Existing `outputs/corpus/snyk` + `corpus.jsonl` | Package corpus flows |
| Curated local scans → `work/sarif/local/*.sarif` | Benchmarks, oasis-*, Xbow, curl, etc. |
| `outputs/juice-shop`, `outputs/kikenscala` | Extra Snyk SARIF samples (from legacy sast-grouping scratchpad) |
| `config/research-builtins.json` | Package-scoped FQNs for LAI + C/C++ |
| Local `semgrep-rules` trees | Pattern-sources/sinks + CWE metadata |

CodeFlow semantics: first location = source, last = sink when `len(locations) > 1`.
