# Agent Prompt: Autonomous SARIF Source/Sink Corpus Pipeline

## Mission

Build an autonomous, containerized pipeline that:

1. Clones or updates OSS repositories from a manifest.
2. Runs **Opengrep** and/or **Snyk Code** in isolated containers, emitting SARIF.
3. Extracts **Source / Sink / Propagator clusters** from SARIF `codeFlows` using a **single-file, parallel-safe CLI** (evolution of `tools/semantic-cluster-analysis.py`).
4. Normalizes and exports rows with: **CWE, Language, Source, Sink, Severity** (+ provenance metadata) for downstream rule authoring, benchmarking, or ML corpora.

Target repo: `opengrep-experiments` (or sibling). Pin Opengrep **v2.1.0**. Default corpus scans use `--taint-intrafile` for intra-file interprocedural taint. For native cross-file taint (Opengrep 2.x), pass `--enable-interfile` and use rules with `options.taint_interfile: true` (AND of flag + rule option). Holocron stitching remains a separate A/B baseline — see `docs/INTERFILE_AB.md`.

---

## Non-Goals (v1)

- Cross-file stitching (holocron) — out of scope; this pipeline consumes single-tool SARIF only.
- Official OWASP scorecard generation — optional later; v1 focuses on source/sink corpus export.
- Mutating scanned repositories.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│  repos.manifest.json  (or CSV) — url, ref, language hints, tier       │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                    ┌───────────▼───────────┐
                    │  orchestrator.py       │  loop: clone → scan → extract → append
                    │  (or shell + docker)   │
                    └───────────┬───────────┘
          ┌─────────────────────┼─────────────────────┐
          │                     │                     │
   ┌──────▼──────┐      ┌───────▼───────┐     ┌───────▼────────┐
   │ opengrep     │      │ snyk-code     │     │ sarif-extract  │
   │ container    │      │ container     │     │ (one-file CLI) │
   │ → .sarif     │      │ → .sarif      │     │ parallel pool  │
   └──────────────┘      └───────────────┘     └───────┬────────┘
                                                        │
                                              ┌─────────▼──────────┐
                                              │ corpus.jsonl / .csv  │
                                              │ CWE, Lang, Src, Sink │
                                              │ Severity, tool, repo │
                                              └──────────────────────┘
```

**Concurrency model**

| Stage | Parallelism |
|-------|-------------|
| Repo loop | N workers (configurable); one repo per worker |
| Opengrep + Snyk per repo | Sequential inside repo (or parallel if CPU/RAM allows) |
| `sarif-extract` per SARIF | Process pool over **rules** or **results** (see CLI) |

---

## Deliverables

| Artifact | Description |
|----------|-------------|
| `tools/sarif-extract.py` | Single-file CLI (~400–600 LOC). No imports from holocron. Stdlib + optional `orjson` for speed. |
| `docker/opengrep-scan/Dockerfile` | Pinned Opengrep release + rule pack mount |
| `docker/snyk-scan/Dockerfile` | Pinned Snyk CLI + `SNYK_TOKEN` at runtime |
| `scripts/run-corpus-pipeline.sh` | POSIX entrypoint (also `run-corpus-pipeline.ps1` for Windows hosts driving Docker) |
| `config/repos.manifest.json` | Repo inventory (extend pattern from `references/MANIFEST.json`) |
| `config/opengrep-rules/` | Pointer or submodule path to rule packs per language |
| `outputs/corpus/` | `{tool}/{repo}/{scan_id}/*.sarif` + `corpus.jsonl` |

---

## One-File CLI: `sarif-extract.py`

### Responsibilities

1. Parse SARIF 2.1 generically (Opengrep, Snyk, others).
2. For each result with `codeFlows`, walk `threadFlows[].locations[]`.
3. Classify each step as **source** (index 0), **sink** (index last, or sole step), **propagator** (middle).
4. **Cluster** by normalized segment text (existing hotspot logic).
5. Attach metadata: CWE, language, severity, rule id, tool name.
6. Emit **JSONL** (one row per source–sink pair per cluster, or per cluster aggregate — see schema).

### CLI interface

```bash
python tools/sarif-extract.py \
  --sarif /data/BenchmarkJava/opengrep.sarif \
  --repo /data/BenchmarkJava \
  --tool opengrep \
  --output /out/BenchmarkJava-opengrep.jsonl \
  --workers 8 \
  --format jsonl

# Batch mode (orchestrator calls once):
python tools/sarif-extract.py batch \
  --manifest /config/scan-manifest.json \
  --output-dir /out/corpus \
  --workers 16
```

### Parallelism (required)

- Use `concurrent.futures.ProcessPoolExecutor`.
- **Unit of work**: one `(rule_id, code_flow_index)` or one `result_index` with codeFlows.
- Workers must not write files; parent merges JSONL rows.
- Deterministic sort before write (repo, tool, rule_id, source, sink).

### SARIF parsing rules (spec-compliant)

Implement these helpers (port from `semantic-cluster-analysis.py`):

- `build_uri_base_map(run, repo_path)` — `%SRCROOT%` → `--repo`
- `resolve_artifact_path(artifact_location, uri_bases, repo_path)` — absolute URI, relative URI, `file://`
- `region_bounds(region)` — optional SARIF region fields
- `region_snippet(region)` — prefer `snippet.text`, else read from disk
- `location.get("id")` — optional; do not require

### Classification enhancements (over v1 cluster script)

Prefer producer hints when present:

| Producer | Source hint | Sink hint |
|----------|-------------|-----------|
| Opengrep | `location.message.text` starts with `Source:` | starts with `Sink:` |
| Snyk | first step / tags contain `Source*` | last step |
| Fallback | index 0 = source, index n-1 = sink | |

### Normalization for clustering keys

```python
def normalize_segment(text: str) -> str:
    # collapse whitespace, strip; optional: truncate to 500 chars for key
    return " ".join(text.split())
```

---

## Export Schema

### Primary row: `corpus.jsonl` (schema v1.0)

Each line is **one SARIF finding flow** (`result` × `codeFlow` × `threadFlow`). Source, sink, and propagators come from **that flow only** — never cross-producted across findings for the same rule.

```json
{
  "schema_version": "1.0",
  "scan_id": "2026-09-01T12:00:00Z_benchmarkjava",
  "tool": "snyk",
  "tool_version": "1.1307.0",
  "repo": {
    "name": "BenchmarkJava",
    "url": "https://github.com/OWASP-Benchmark/BenchmarkJava.git",
    "ref": "main",
    "path": "/work/BenchmarkJava"
  },
  "rule_id": "java/XSS/test",
  "cwe": ["CWE-79"],
  "language": "java",
  "severity": "warning",
  "finding_message": "Unsanitized input from an HTTP parameter flows into...",
  "flow_kind": "path",
  "flow_steps": 12,
  "source": {
    "segment": "request.getCookies()",
    "file": "src/main/java/.../BenchmarkTest00004.java",
    "line": 54,
    "column": 50
  },
  "sink": {
    "segment": "response.getWriter().println(bar)",
    "file": "src/main/java/.../BenchmarkTest00004.java",
    "line": 60,
    "column": 13
  },
  "propagators": [
    {"segment": "bar", "file": "...", "line": 58, "column": 9}
  ],
  "flow_chain": [
    {"step": 0, "role": "source", "segment": "...", "file": "...", "line": 54, "column": 50}
  ],
  "result_index": 12,
  "flow_index": 0,
  "thread_index": 0
}
```

#### `flow_kind`

| Value | Meaning |
|-------|---------|
| `path` | Multi-step taint path; source and sink differ |
| `point` | Single-site finding (all steps same line/snippet) |
| `credential` | Hardcoded secret / credential rule family |

### Flat CSV alternative (for spreadsheets)

Columns: `tool`, `repo`, `rule_id`, `cwe`, `language`, `severity`, `flow_kind`, `source_segment`, `source_file`, `source_line`, `sink_segment`, `sink_file`, `sink_line`, `flow_steps`, `result_index`

### Required fields (user request)

| Field | Source |
|-------|--------|
| **CWE** | See extraction table below |
| **Language** | Rule metadata, tags, or file extension heuristic |
| **Source** | First-step segment in this flow (`flow_chain[0]` or role=source) |
| **Sink** | Last-step segment in this flow |
| **Severity** | SARIF `result.level` → else `rule.defaultConfiguration.level` → else rule metadata |

---

## Metadata Extraction by Tool

### Snyk Code SARIF

| Field | Location |
|-------|----------|
| CWE | `run.tool.driver.rules[].properties.cwe` — e.g. `["CWE-79"]` |
| Language | `properties.tags` — first tag matching known lang, or `java` from `java/` rule prefix |
| Severity | `result.level` or `rules[].defaultConfiguration.level` (`error`/`warning`/`note`) |
| Rule ID | `result.ruleId` — e.g. `java/XSS` |

### Opengrep SARIF

| Field | Location |
|-------|----------|
| CWE | **Not in SARIF by default.** Resolve via sidecar: load rule YAML from `--rules-dir`, key = rule id suffix or full id. Parse `metadata.cwe` (list of `"CWE-79: ..."` strings → extract `CWE-79`). |
| Language | Rule YAML `languages[0]`, or infer from `ruleId` path (`...java...`), or file extension |
| Severity | `rules[].defaultConfiguration.level` (`warning`/`error`); map from rule YAML `severity: WARNING` when building sidecar |
| Rule ID | `result.ruleId` — often prefixed with pack path |

**Implementation requirement**: `sarif-extract.py` accepts `--rules-dir` for Opengrep scans to enrich CWE/language. Cache parsed YAML in memory per process.

```python
def parse_cwe_from_metadata(meta) -> list[str]:
    cwes = meta.get("cwe") or []
    out = []
    for item in cwes:
        m = re.match(r"(CWE-\d+)", str(item))
        if m:
            out.append(m.group(1))
    return out or []
```

---

## Container Design

### `docker/opengrep-scan/Dockerfile`

```dockerfile
FROM debian:bookworm-slim
ARG OPENGREP_VERSION=v2.1.0
# Install opengrep_linux_x86 or windows-equivalent via release URL
# Entrypoint: /entrypoint.sh
```

**`entrypoint.sh` contract:**

```bash
#!/bin/sh
# Env: SCAN_TARGET, RULES_CONFIG, OPENGREP_EXTRA_ARGS, OUT_SARIF
# Default: intrafile. For native interfile, set OPENGREP_EXTRA_ARGS='--enable-interfile'
# and ensure rules carry options.taint_interfile: true.
opengrep scan \
  --config "${RULES_CONFIG}" \
  --taint-intrafile \
  --dataflow-traces \
  --sarif \
  --sarif-output="${OUT_SARIF}" \
  --quiet \
  ${OPENGREP_EXTRA_ARGS} \
  "${SCAN_TARGET}"
```

Mount:

- `/work/repo` — read-only source
- `/rules` — rule pack (e.g. `semgrep-rules/java/lang/security/audit`)
- `/out` — SARIF output

### `docker/snyk-scan/Dockerfile`

```dockerfile
FROM snyk/snyk:docker  # or install snyk-cli pinned version
# Env: SNYK_TOKEN (required), SCAN_TARGET, OUT_SARIF
```

**`entrypoint.sh` contract:**

```bash
snyk code test \
  --sarif-file-output="${OUT_SARIF}" \
  "${SCAN_TARGET}"
```

Secrets: `SNYK_TOKEN` via Docker secret or env file (never commit).

### Orchestrator loop (pseudocode)

```python
for repo in manifest.repos:
    workdir = clone_or_pull(repo.url, repo.ref)
    scan_id = f"{utcnow()}_{repo.name}"

    if run_opengrep:
        docker_run("opengrep-scan", env={...}, volumes={workdir, rules, out})
        sarif_extract(f"{out}/opengrep.sarif", tool="opengrep", rules_dir=rules)

    if run_snyk:
        docker_run("snyk-scan", env={SNYK_TOKEN}, volumes={workdir, out})
        sarif_extract(f"{out}/snyk.sarif", tool="snyk")

    append_jsonl(global_corpus, repo_rows)
```

**Failure policy**: log and continue to next repo; write `scan_status.json` per repo.

---

## Repo Manifest (`config/repos.manifest.json`)

Extend `references/MANIFEST.json` pattern:

```json
{
  "schema_version": "1",
  "repos": [
    {
      "name": "BenchmarkJava",
      "url": "https://github.com/OWASP-Benchmark/BenchmarkJava.git",
      "ref": "main",
      "language": "java",
      "scan_paths": ["src/main/java"],
      "tier": 1,
      "enabled": true
    }
  ],
  "opengrep": {
    "version": "v2.1.0",
    "rules_by_language": {
      "java": "rules/semgrep-rules/java/lang/security/audit",
      "python": "rules/semgrep-rules/python"
    },
    "extra_args": ["--taint-intrafile"]
  },
  "snyk": {
    "enabled": true
  }
}
```

Reuse `tools/fetch_references.py` for clone/update; add `scan_paths` and `enabled` fields.

---

## Parallel Execution Plan

```
Orchestrator (1 process)
├── repo worker pool (size=R)
│   └── per repo: docker opengrep → docker snyk → sarif-extract (workers=W)
└── merge corpus.jsonl (file lock or per-repo files + final cat)
```

**Recommended defaults**: `R=2`, `W=8` on 8-core host. Opengrep is CPU-heavy; Snyk needs network + token.

**Idempotency**: skip scan if `{out}/{repo}/{scan_id}/opengrep.sarif` exists and `--force` not set.

---

## Acceptance Criteria

1. **Snyk SARIF** from BenchmarkJava → JSONL with ≥1 row per taint rule cluster; CWE populated for `java/XSS`, `java/Sqli`, etc.
2. **Opengrep SARIF** → JSONL without crash; CWE populated when `--rules-dir` points at rule YAML.
3. **Same sink families** as manual cluster run: `response.getWriter()`, `r.exec(`, `prepareStatement(` align with prior `*-hotspots.txt` output.
4. **Parallel**: `sarif-extract --workers 8` ≥1.5× faster than `--workers 1` on 3k-finding SARIF.
5. **Container**: `docker run opengrep-scan` produces valid SARIF on mounted repo without host install.
6. **Loop**: manifest with 3 repos runs unattended; failures isolated per repo.

---

## Implementation Tasks (ordered)

1. **`sarif-extract.py`** — port SARIF helpers + cluster logic; add JSONL emitter + metadata resolvers.
2. **Rule YAML sidecar loader** — CWE/language/severity for Opengrep.
3. **`docker/opengrep-scan`** — pinned binary, entrypoint, CI build.
4. **`docker/snyk-scan`** — token injection, entrypoint.
5. **`scripts/orchestrator.py`** — manifest loop, docker invocation, status files.
6. **`config/repos.manifest.json`** — seed with BenchmarkJava + 2 small OSS repos.
7. **Tests** — golden JSONL rows from checked-in SARIF snippets (small fixtures, not full BenchmarkJava).
8. **Docs** — README section linking this file.

---

## Agent Instructions (copy-paste prompt)

```
You are implementing the SARIF Source/Sink Corpus Pipeline described in
opengrep-experiments/docs/SARIF_CORPUS_PIPELINE_AGENT.md.

Constraints:
- sarif-extract MUST be a single file (tools/sarif-extract.py), stdlib-only unless orjson justified.
- SARIF parsing MUST follow SARIF 2.1 (optional location.id, absolute/relative URIs, snippet fallback).
- Export JSONL rows with: CWE, Language, Source, Sink, Severity (+ tool, repo, rule_id).
- Opengrep CWE comes from --rules-dir YAML metadata; Snyk CWE from SARIF rule properties.
- Scanning runs in Docker; orchestrator loops over config/repos.manifest.json.
- Parallelize sarif-extract with ProcessPoolExecutor over results/rules.
- Do not break existing tools/semantic-cluster-analysis.py; deprecate after sarif-extract works.

Start with sarif-extract.py + unit tests using:
  outputs/benchmarkjava/opengrep-intrafile.sarif
  outputs/benchmarkjava/snyk-code.sarif
  repo root: G:/GitHub/BenchmarkJava
  rules-dir: opengrep/tests/semgrep-rules (or submodule path)

Verify output includes XSS source request.getCookies() and sink response.getWriter() clusters.
Then add Dockerfiles and orchestrator.
```

---

## Example End-to-End Commands (target state)

```bash
# 1. Fetch repos
python tools/fetch_references.py --manifest config/repos.manifest.json

# 2. Run full pipeline
python scripts/orchestrator.py \
  --manifest config/repos.manifest.json \
  --output outputs/corpus \
  --tools opengrep,snyk \
  --repo-workers 2 \
  --extract-workers 8

# 3. Manual single-repo debug
docker run --rm \
  -v "$(pwd)/work/BenchmarkJava:/work/repo:ro" \
  -v "$(pwd)/rules:/rules:ro" \
  -v "$(pwd)/out:/out" \
  -e SCAN_TARGET=/work/repo/src/main/java \
  -e RULES_CONFIG=/rules/java/lang/security/audit \
  -e OUT_SARIF=/out/opengrep.sarif \
  opengrep-scan:latest

python tools/sarif-extract.py \
  --sarif out/opengrep.sarif \
  --repo work/BenchmarkJava \
  --tool opengrep \
  --rules-dir rules \
  --output out/benchmarkjava-opengrep.jsonl \
  --workers 8
```

---

## Open Questions (decide during implementation)

1. **Row granularity**: **Resolved** — one row per individual finding flow (`schema_version: 1.0`).
2. **Propagators in export**: **Resolved** — per-flow `propagators[]` plus full `flow_chain[]` on each row.
3. **Language detection** for multi-lang repos: per-finding from file ext vs repo-level default?
4. **Snyk rate limits**: backoff / retry policy in orchestrator.

### Regenerate corpus from existing SARIF (no rescan)

```powershell
python tools/sarif-extract.py build-manifest `
  --snyk-root outputs/corpus/snyk `
  --work-root work/corpus-repos `
  --output outputs/corpus/regenerate-manifest.json

python tools/sarif-extract.py batch `
  --manifest outputs/corpus/regenerate-manifest.json `
  --output-dir outputs/corpus `
  --per-repo --workers 4 --flow-workers 4
```

---

## References

- Existing cluster tool: `tools/semantic-cluster-analysis.py`
- Sample SARIF: `outputs/benchmarkjava/{opengrep-intrafile,snyk-code}.sarif`
- Repo fetch pattern: `tools/fetch_references.py`, `references/MANIFEST.json`
- Opengrep scan flags: `--taint-intrafile --dataflow-traces --sarif` (default corpus); native cross-file: add `--enable-interfile` with rules that set `options.taint_interfile: true`
- Interfile A/B smoke: `docs/INTERFILE_AB.md`, `tools/interfile-ab.py`
- Snyk scan flags: `snyk code test --sarif-file-output=...`
