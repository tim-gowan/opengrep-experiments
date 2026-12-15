This is a sandbox environment from which we are to attempt to stitch together complete data flows from taint analysis through a set of rules. This project leverages the Opengrep engine (forked from Semgrep OSS). Pin the host binary / sibling checkout to **Opengrep v2.1.0**.

Opengrep 2.x supplies:
- `--taint-intrafile` — intra-file interprocedural taint (cross-function within one file; known limits on nested classes)
- `--enable-interfile` + rule `options.taint_interfile: true` — native project-wide cross-file taint

**Holocron stitching remains the baseline** for A/B comparison and residual gaps (cases native interfile still misses). Do not assume Semgrep Pro syntax or configs; verify against this Opengrep release.

DO NOT MAKE ASSUMPTIONS AROUND CONFIGURATION OR SYNTAX OF THE RULES AND TOOL — USE THE PINNED OPENGREP 2.1 ENGINE AND ITS DOCS.


## Parameters: 
1. The rules are to trace taint from a known Source, Sink entity through mapping of AST boundaries of each file. 

2. The file-scoped results must have semantic matches to stitch together across the fields in the JSON output. 

3.The INTERSECTION of two or more finding output attributes MUST include ALL True Positive findings. False Positive flows are acceptable so long as the Intersection has complete recall.
In Essence: When a finding traces or provides a value like "testclass0002.class0001.test_method_0002" Then the backwards pass must also provide that same method somehow at the highest possible degree of substrings matching.

### Intersection Boundary Concept
**Forward Pass (Source Rule):** Traces from `sys.argv` → Class2 (caller) → **Class1 (callee boundary)** ← STOPS HERE  
**Backward Pass (Sink Rule):** Traces from **Class1 (callee boundary)** ← Class1.method ← sink ← STARTS HERE  
**Intersection:** Both passes meet at the Class1 boundary where Class2 calls into Class1

## AppSec Modeling Guidance
- Treat framework-provided request objects (Flask, FastAPI, Django, etc.) as default sources. Flask `request.args/form/json/...` MUST be modeled explicitly rather than inferred.
- Likewise, obvious sinks (database execution, subprocess invocation, template rendering) MUST be enumerated as inputs to the rule generator. Do not rely on heuristics.
- When a framework decorator or router is present (e.g., `@app.route`), capture it via `pattern-inside` so that route variables are bound to metavariables available to stitching.
- Templates should include audit metadata (type and implication) and be decomposed into atomic propagation relationships so every hop is reviewable.
- Likewise the same principle for: Reflection, Dynamic Programming, Pathfinding complexity of branching control flows. Treat these as an atomic program analysis unit. 
- IMPORTANT: Rules that are generated that is modeling these class of patterns are marked accordingly.

## Rule pack locations
- **Taint / holocron:** `.opengrep-rules/` (`sources/`, `sinks/`, `templates/`). Probe output under `.opengrep-rules/generated/` is gitignored.
- **Nontaint (search-mode) sources/sinks:** `packs/nontaint/` — see `packs/nontaint/README.md`. Catalog JSONL is regenerable/gitignored; rebuild via `tools/build-catalog.py` + `tools/emit-nontaint-rules.py`.
- **Noir framework inventory sources:** `packs/noir/sources/<language>/<framework>/` — synced from sibling `../noir` (`owasp-noir/noir` detector YAML) via `tools/sync-noir-rules.py`.
- **Fixture-colocated rules:** `src/control-inversion/rules/`, `src/mlops/rules/`, `src/jwk-secrets/rules*/`.
- **Native interfile A/B smoke:** `src/interfile-smoke/` — see `docs/INTERFILE_AB.md`.

## Engine pin
- Sibling source: `G:\GitHub\opengrep` @ tag `v2.1.0` (branch `opengrep-2.1.0`)
- Host binary: `G:\Tools\opengrep.exe` (or `ENDOR_SCAN_OPENGREP_PATH` / `~/.opengrep/cli/latest`)
- Verify: `opengrep --version` → `2.1.0`

## Commands Cheatsheet:
** Running a re-index**
cd G:\GitHub\BenchmarkPythonA && .\venv\Scripts\Activate.ps1 && holocron build-index 

** Running a stitch:**
cd G:\GitHub\BenchmarkPythonA && .\venv\Scripts\Activate.ps1 && holocron stitch --findings-dir outputs/findings --index outputs/indices/class_index.json --output outputs/stitched.json 2>&1 | Select-Object -Last 40

** Native interfile A/B smoke:**
uv run python tools/interfile-ab.py

** Holocron vs native (BenchmarkPythonA):**
uv run python tools/holocron-vs-native.py

** Juice-Shop + BenchmarkJava vs Snyk:**
uv run python tools/benchmark-compare.py
# or reuse prior Snyk SARIF:
uv run python tools/benchmark-compare.py --skip-snyk

** Sync Noir → packs/noir/sources/<language>/<framework>/:**
uv run --with pyyaml python tools/sync-noir-rules.py --pull --clean

