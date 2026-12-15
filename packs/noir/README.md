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

Noir commit: `eeff1dce19e1f65abdeeb27fb8e6750f4321c4c2`  
Rules written: **252** (skipped: 0)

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
