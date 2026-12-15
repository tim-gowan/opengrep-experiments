# Legacy: `sast-grouping-strategy` absorption

The sibling directory `G:\GitHub\sast-grouping-strategy` was an early scratchpad for
**SARIF codeFlow hotspot clustering** (group findings by shared source / sink /
propagator segment text). That work is absorbed here; the scratchpad is safe to delete
after local `outputs/` samples are present (see below).

## Where the ideas live now

| Legacy artifact | Status in this repo |
|-----------------|---------------------|
| `semantic-cluster-analysis.py` | Superseded by [`tools/semantic-cluster-analysis.py`](../tools/semantic-cluster-analysis.py) (SARIF 2.1 `uriBaseId` / `file://` resolution, optional region snippets). Do not replace with the older script. |
| Hotspot → corpus export | Evolved into [`tools/sarif-extract.py`](../tools/sarif-extract.py) (JSONL/CSV, parallel rule workers, CWE/lang/severity). Spec: [`SARIF_CORPUS_PIPELINE_AGENT.md`](SARIF_CORPUS_PIPELINE_AGENT.md). |
| BenchmarkJava Snyk SARIF + hotspots | Already under `outputs/benchmarkjava/` (regenerable). |
| juice-shop / kikenscala Snyk SARIF + hotspots | Copied to `outputs/juice-shop/` and `outputs/kikenscala/` (gitignored `outputs/`). |
| Endor `BenchmarkJava_*_endor-sarif.json` | **Not migrated.** `endorctl` SARIF had thousands of results but **zero `codeFlows`**, so the cluster pipeline cannot extract sources/sinks. |
| `SemgrepRules.json` | **Not migrated.** Tenant Endor rule dump (`endor-solutions-tgowan`); regenerable via API; unrelated to OpenGrep packs here. |
| `package.json` / jquery | Scaffold noise; discarded. |

## Insight retained

1. **Cluster key** = normalized code segment text from each `codeFlow` step; classify index `0` as source, last as sink, middle as propagator (single-step → sink).
2. **Extended segment** (paren-balanced call expansion) is useful for review dumps (`--print-extended`); corpus rows prefer the primary segment + file/line metadata.
3. Producers without `codeFlows` (e.g. some Endor exports) are out of scope for this extractor — use tools that emit thread flows, or a different aggregation path.

## Local sample layout (gitignored)

```
outputs/benchmarkjava/   # pre-existing
outputs/juice-shop/      # from legacy scratchpad
outputs/kikenscala/      # from legacy scratchpad
outputs/legacy-sast-grouping/  # MIGRATION.txt + historical BenchmarkJava cluster dump
```

Re-run clustering (example):

```bash
python tools/semantic-cluster-analysis.py \
  --sarif outputs/juice-shop/snyk-code.sarif \
  --repo /path/to/juice-shop \
  --output outputs/juice-shop/snyk-hotspots.txt
```

For corpus JSONL, prefer `tools/sarif-extract.py` over the text hotspot dump.
