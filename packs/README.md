# Rule packs

| Path | Mode | Purpose |
|------|------|---------|
| [`nontaint/`](nontaint/) | search | SARIF-mined + research source/sink APIs |
| [`noir/`](noir/) | search | OWASP Noir detector → `sources/<language>/<framework>/` |
| [`../.opengrep-rules/`](../.opengrep-rules/) | taint | Holocron forward/backward stitching |

Fixture-specific rules stay under `src/<fixture>/rules/` (not here).

### Noir sync

```bash
# Sibling clone: G:/GitHub/noir (or ../noir)
uv run --with pyyaml python tools/sync-noir-rules.py --pull --clean
# missing clone:
uv run --with pyyaml python tools/sync-noir-rules.py --clone-if-missing --clean
```
