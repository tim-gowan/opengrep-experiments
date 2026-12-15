# MLOps Governance Mockups

This directory contains small, framework-level mockups that model how MLOps governance decisions are made in production-style systems.

## Why this submodule exists

The goal is to express MLOps controls in terms that align with DevSecOps:

- input data versioning as provenance and traceability (similar to code commits/SBOM discipline)
- validation versioning as policy-as-code and auditable release criteria
- benchmarking as baseline comparison before promotion (similar to canary/APM gating)

These examples are intentionally minimal so the dataflow from request/input to promotion decision is easy to inspect and extend.

## What we are modeling

The current mock service in `mlops_governance.py` demonstrates:

- capture of governance inputs (`data_snapshot`, `validation_policy_version`, `benchmark_baseline_id`)
- construction of a governance bundle for evaluation
- generation of a governance report
- controlled promotion of a candidate release

In short, this directory represents the "decision path" from model candidate metadata to production promotion.

## W&B SDK context (model lifecycle integration)

Weights & Biases (W&B) SDK patterns are relevant here because they formalize experiment tracking and model artifact lineage in code. A typical flow from their landing page is:

```python
import wandb
run = wandb.init(project="my-model-training-project")
run.config = {"epochs": 1337, "learning_rate": 3e-4}
run.log({"metric": 42})
my_model_artifact = run.log_artifact("./my_model.pt", type="model")
```

This pattern maps directly to governance concerns:

- `wandb.init(...)` establishes run identity and audit context
- `run.config = {...}` records training/validation parameters as immutable run metadata
- `run.log({...})` captures benchmark and quality signals over time
- `run.log_artifact(..., type="model")` creates versioned model artifacts for traceable promotion

## Practical intent

Use this directory as a baseline for:

- documenting model promotion criteria
- connecting model metadata to release decisions
- adding future examples for policy checks, fairness gates, drift checks, and rollback logic

Reference: [Weights & Biases: The AI developer platform](https://wandb.ai/site/)
