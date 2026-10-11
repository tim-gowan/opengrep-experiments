# ShopOps Portal (frankenvulns-webapp)

Purposefully vulnerable internal ops console: Flask + Jinja + a little JS/TS, plus a relay sidecar. Intentional sinks are marked `#FVULN-…` for grep.

## Run

```bash
docker compose up --build
```

- Portal: http://localhost:8080/
- Relay: http://localhost:8081/health

Stop with `docker compose down -v`.

## Docs

- [exploits/](exploits/) — one writeup per relevant issue (preconditions, steps, CIA impact)
- [expected-findings.csv](expected-findings.csv) — marker locations (SARIF-style regions)

Regenerate derived files (god-module, size fixtures, minified pack, exploits index, CSV):

```bash
python scripts/prepare.py
```
