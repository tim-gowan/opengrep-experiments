from flask import Flask, request


app = Flask(__name__)


class GovernanceBundle:
    def __init__(self, data_snapshot, validation_policy_version, baseline_id):
        self.data_snapshot = data_snapshot
        self.validation_policy_version = validation_policy_version
        self.baseline_id = baseline_id


class MLOpsGovernanceService:
    def evaluate_candidate(self, bundle):
        # In a real pipeline this is where data provenance, policy checks,
        # and benchmark results are assembled into a release decision.
        return {
            "data_snapshot": bundle.data_snapshot,
            "validation_policy": bundle.validation_policy_version,
            "benchmark_baseline": bundle.baseline_id,
            "approved": True,
        }


class ReleasePipeline:
    def promote(self, report):
        return {"release": "candidate-v2.1", "report": report}


governance_service = MLOpsGovernanceService()
release_pipeline = ReleasePipeline()


@app.route("/mlops/governance/promote", methods=["POST"])
def promote_candidate():
    payload = request.json or {}

    data_snapshot = payload.get("data_snapshot")
    validation_policy_version = payload.get("validation_policy_version")
    benchmark_baseline_id = payload.get("benchmark_baseline_id")

    candidate = GovernanceBundle(
        data_snapshot,
        validation_policy_version,
        benchmark_baseline_id,
    )
    governance_report = governance_service.evaluate_candidate(candidate)
    return release_pipeline.promote(governance_report)
