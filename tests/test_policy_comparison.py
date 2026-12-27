"""The comparator sees the same labels and completed requests as the live policy."""

from app import evaluation


def test_role_only_and_adaptive_on_identical_samples(monkeypatch):
    def sample(role_denied, decision):
        return {
            "policy": {"role_denied": role_denied},
            "decision": decision,
            "anomaly_score": 0.4,
            "risk_score": 45,
            "latency_ms": 2,
        }

    def run(scenario, **kwargs):
        if scenario == "unavailable":
            raise RuntimeError("no samples available")
        return [sample(False, "CHALLENGE"), sample(True, "RESTRICT")]

    monkeypatch.setattr(evaluation.simulator, "SCENARIOS", [
        {"id": "complete", "name": "Example", "technique": "test", "severity": "high"},
        {"id": "unavailable"},
    ])
    monkeypatch.setattr(evaluation.simulator, "run_scenario", run)
    monkeypatch.setattr(evaluation.simulator, "run_normal", lambda *a, **kw: [sample(False, "ALLOW")])
    metrics = evaluation.run_evaluation(normal_samples=1, variants=2, persist_run=False)
    assert metrics["role_only"]["total"] == metrics["detection"]["total"] == 3
    assert metrics["role_only"]["tp"] == 1
    assert metrics["detection"]["tp"] == 2
    assert metrics["role_only"]["fp"] == metrics["detection"]["fp"] == 0
    assert metrics["availability"] == {
        "successful": 3, "total": 5, "rate": 60, "engine_errors": 1, "missing_samples": 2,
    }
