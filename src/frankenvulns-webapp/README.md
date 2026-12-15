# ShopOps Portal (frankenvulns-webapp)

Purposefully vulnerable internal ops console: Flask + Jinja + a little JS/TS, plus a relay sidecar. Intentional sinks are marked `#FVULN-…` for grep.

## Run

```bash
docker compose up --build
```

- Portal: http://localhost:8080/
- Relay: http://localhost:8081/health

Stop with `docker compose down -v`.

## Validate exploits (runtime)

With compose up, the validator loads `rbf/fixtures/**/fixture.yaml` and issues GET `http_query` probes (the only HTTP transport rbf-tools accepts):

```bash
docker compose up --build -d
python scripts/validate_exploits.py
python scripts/validate_exploits.py --case python/sqli/order_search
```

Writes gitignored `artifacts/payload-result.json`, `artifacts/operation-ledger.jsonl`, and `artifacts/assertion-verdict.json`, plus [exploits/runtime-results.json](exploits/runtime-results.json) and [exploits/runtime-results.md](exploits/runtime-results.md). Required checks are HTTP status and a response marker. Tetragon/Beyla checks are optional and are skipped here. Exit code is non-zero only when a required check fails.

## rbf-tools

This app is the application under test. rbf-tools stays a separate repo and is not modified.

- [rbf/profile.json](rbf/profile.json) — `rbf.aut_profile.v1` profile `shopops` (service `target`, port 8080, readiness `/health`)
- [rbf/compose.target.yaml](rbf/compose.target.yaml) — overlay that maps the ShopOps image onto rbf's `target` service and adds the relay sidecar
- [rbf/fixtures/](rbf/fixtures/) — one `fixture.yaml` per GET stimulus under `/rbf/v1`

From a checkout of rbf-tools, merge the overlay (Compose v2.24+):

```bash
docker compose -f compose.yaml -f /path/to/frankenvulns-webapp/rbf/compose.target.yaml --profile default up --build
```

Build context in the overlay is the ShopOps repo root, relative to `rbf/compose.target.yaml`. Point an rbf AUT profile at `rbf/profile.json` (`aut_profile: shopops` is already set on each fixture). Stimulus URLs are `http://127.0.0.1:8080/rbf/v1/...` with a single query parameter. Full probe correlation (Alloy, Tetragon, Beyla) stays in rbf-tools CI; this repo's validator only checks the HTTP contract.

## Docs

- [exploits/](exploits/) — one writeup per relevant issue (preconditions, steps, CIA impact)
- [expected-findings.csv](expected-findings.csv) — marker locations (SARIF-style regions)

Regenerate derived files (god-module, size fixtures, minified pack, exploits index, CSV):

```bash
python scripts/prepare.py
```

