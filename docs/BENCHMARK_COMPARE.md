# Benchmark compare (Opengrep 2.1 vs Snyk)

Compares **Opengrep v2.1.0** (`--taint-intrafile` and `--enable-interfile`) against **Snyk Code** on:

- `G:/GitHub/BenchmarkJava` — OWASP `expectedresults-1.2.csv` TP/FN **and** SARIF overlap
- `G:/GitHub/juice-shop` — SARIF overlap (path + CWE)

Holocron stitch baseline vs native interfile on BenchmarkPythonA is separate: `tools/holocron-vs-native.py`.

## Config

[`config/benchmark-compare.json`](../config/benchmark-compare.json)

Rule packs:

- Upstream: `G:/GitHub/opengrep/tests/semgrep-rules` — java/lang/security, java/servlets, java/spring, javascript/lang/security, javascript/express, typescript
- Supplemental (BenchmarkJava gaps): [`packs/semgrep-style/java/lang/security`](../packs/semgrep-style/java/lang/security) — session **name**/key trust-boundary (`CWE-501`) and NIO `Paths.get` / `Files.newInputStream` path traversal (`CWE-22`)

Paths starting with `packs/` resolve from this repo root; other packs resolve under `semgrep_rules_root`.

Interfile arm uses a **gitignored** derived copy under `work/derived-rules/` with `options.taint_interfile: true` overlaid onto `mode: taint` rules (skipped when `interfile` / `taint_interfile` already set).

## Commands

```bash
# Holocron stitch vs native interfile (BenchmarkPythonA)
uv run python tools/holocron-vs-native.py

# Wide compare (requires Opengrep 2.1 on PATH)
uv run python tools/benchmark-compare.py

# Reuse prior Snyk SARIF from work/sarif/local when SNYK_TOKEN unset
uv run python tools/benchmark-compare.py --skip-snyk

# Single target
uv run python tools/benchmark-compare.py --only BenchmarkJava
```

## Outputs

- `outputs/holocron-vs-native/` — stitch vs native summary
- `outputs/benchmark-compare/sibling-shas.json` — refreshed sibling HEADs
- `outputs/benchmark-compare/<repo>/` — per-arm SARIF + `summary.md`
- `outputs/benchmark-compare/rollup.md` — combined report
