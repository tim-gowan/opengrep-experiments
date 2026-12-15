# Opengrep 2.x native interfile A/B

Engine pin: **Opengrep v2.1.0**. Holocron stitching remains the baseline; this smoke measures what native `--enable-interfile` already catches on a multi-file Python fixture.

## How to run

```bash
uv run python tools/interfile-ab.py
```

Artifacts (gitignored): `outputs/interfile-ab/`.

## Fixture

`src/interfile-smoke/app/`:

1. `source_flow.py` — `source(...)` then `Helper().process(...)` (forward boundary)
2. `helper.py` — `Helper.process` → `sink(...)` (backward boundary + e2e sink)
3. `main.py` — entry that calls `start(...)`

Rules under `src/interfile-smoke/rules/`:

| Rule | Purpose |
|------|---------|
| `e2e-intrafile.yml` | Same patterns, `taint_intrafile` only — expect miss on cross-file hop |
| `e2e-interfile.yml` | `taint_interfile: true` + CLI `--enable-interfile` — expect TP |
| `holocron-forward.yml` / `holocron-backward.yml` | Boundary findings for stitch-style A/B at `Helper.process` |

## Latest local run

- Opengrep: `2.1.0`
- Native interfile TP: **True**
- Intrafile under-reports vs native: **True**
- Holocron note: Both forward and backward boundary findings present — stitch baseline can intersect at Helper.process.

| Arm | Findings |
|-----|----------|
| intrafile_only | 0 |
| native_interfile | 1 |
| holocron_forward | 1 |
| holocron_backward | 1 |

## Flags (Opengrep 2.1)

- Intrafile: `opengrep scan --taint-intrafile --config <rule> <target>`
- Native interfile: `opengrep scan --enable-interfile --config <rule> <target>` with `options.taint_interfile: true` on the rule (AND of flag + option)
- Interfile implies intrafile behaviour for those rules

## Related

- Holocron stitch vs native on BenchmarkPythonA: [`tools/holocron-vs-native.py`](../tools/holocron-vs-native.py) → `outputs/holocron-vs-native/`
- Juice-Shop + BenchmarkJava vs Snyk: [`docs/BENCHMARK_COMPARE.md`](BENCHMARK_COMPARE.md)

## Out of scope

- Replacing holocron as the primary stitch path
- Mass-enabling `taint_interfile` across `.opengrep-rules/` / `packs/nontaint/`
