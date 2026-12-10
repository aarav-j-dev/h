"""
Tests for trigger policy evaluation and the comparative evaluation instrument.
"""

from __future__ import annotations

import pytest

from k8sfact.config import TriggerPolicy
from k8sfact.evaluation import (
    ComparativeEvaluation,
    CriterionScore,
    ToolAssessment,
    DEFAULT_WEIGHTS,
)
from k8sfact.triggers import (
    TriggerEvaluator,
    detection_latency_ms,
    parse_falco_event,
    parse_rfc3339,
)


# ---- Falco payload normalisation --------------------------------------


FALCO_PAYLOAD = {
    "output": "12:00:00.123456789: Notice A shell was spawned in a container with an attached terminal",
    "priority": "Warning",
    "rule": "Terminal shell in container",
    "time": "2026-12-08T12:00:00.123456789Z",
    "hostname": "aks-nodepool1-12345678-vmss000000",
    "source": "syscall",
    "tags": ["container", "shell", "mitre_execution", "T1059"],
    "output_fields": {
        "container.id": "a1b2c3d4e5f6",
        "container.name": "api",
        "k8s.ns.name": "payments",
        "k8s.pod.name": "payments-api-7d9f8b-xk2lm",
        "proc.cmdline": "sh",
        "user.name": "root",
    },
}


def test_falco_payload_is_normalised():
    event = parse_falco_event(FALCO_PAYLOAD)
    assert event.rule == "Terminal shell in container"
    assert event.priority == "Warning"
    assert event.namespace == "payments"
    assert event.pod_name == "payments-api-7d9f8b-xk2lm"
    assert event.container_id == "a1b2c3d4e5f6"
    assert event.pod_key == "payments/payments-api-7d9f8b-xk2lm"
    assert "T1059" in event.tags


def test_alternative_field_spellings_are_accepted():
    """Falco has used several key spellings across versions and plugins."""
    payload = dict(FALCO_PAYLOAD)
    payload["output_fields"] = {
        "k8s_pod_name": "legacy-pod",
        "k8s_ns_name": "legacy-ns",
        "container_id": "legacy-id",
    }
    event = parse_falco_event(payload)
    assert event.pod_name == "legacy-pod"
    assert event.namespace == "legacy-ns"
    assert event.container_id == "legacy-id"


def test_payload_without_k8s_metadata_still_parses():
    """Degrade, do not crash: a detection without pod identity is still a detection."""
    event = parse_falco_event({"rule": "Something happened", "priority": "Notice"})
    assert event.rule == "Something happened"
    assert event.pod_name == ""
    assert event.pod_key == ""


def test_trigger_reference_is_content_derived_and_stable():
    """The same event delivered twice must yield the same reference."""
    first = parse_falco_event(FALCO_PAYLOAD)
    second = parse_falco_event(FALCO_PAYLOAD)
    assert first.reference() == second.reference()
    assert len(first.reference()) == 16


def test_trigger_reference_differs_for_different_events():
    other = dict(FALCO_PAYLOAD)
    other["time"] = "2026-12-08T12:00:05.000000000Z"
    assert parse_falco_event(FALCO_PAYLOAD).reference() != parse_falco_event(other).reference()


# ---- timestamp handling -----------------------------------------------


def test_nanosecond_timestamps_parse():
    """Falco emits nine fractional digits; the parser must not reject them."""
    parsed = parse_rfc3339("2026-12-08T12:00:00.123456789Z")
    assert parsed is not None
    assert parsed.year == 2026
    assert parsed.tzinfo is not None


@pytest.mark.parametrize("value", [
    "2026-12-08T12:00:00Z",
    "2026-12-08T12:00:00.123Z",
    "2026-12-08T12:00:00.123456Z",
    "2026-12-08T12:00:00.123456789Z",
    "2026-12-08T12:00:00+01:00",
    "2026-12-08T12:00:00.123456789+00:00",
])
def test_timestamp_variants_parse(value):
    assert parse_rfc3339(value) is not None


def test_unparseable_timestamp_returns_none_rather_than_raising():
    assert parse_rfc3339("not a timestamp") is None
    assert parse_rfc3339("") is None


def test_detection_latency_is_measured():
    event = parse_falco_event(FALCO_PAYLOAD)
    event.received_time = "2026-12-08T12:00:00.323456789Z"
    latency = detection_latency_ms(event)
    assert latency is not None
    assert 199 < latency < 201, f"expected ~200 ms, got {latency}"


# ---- policy evaluation ------------------------------------------------


def _evaluator(**overrides) -> TriggerEvaluator:
    policy = TriggerPolicy(**overrides)
    return TriggerEvaluator(policy, policy_fingerprint="test-fingerprint")


def test_allowlisted_rule_acquires_regardless_of_priority():
    evaluator = _evaluator(priority_threshold="Emergency")
    event = parse_falco_event({**FALCO_PAYLOAD, "priority": "Debug"})
    decision = evaluator.evaluate(event)
    assert decision.acquire is True
    assert "always-acquire" in decision.reason


def test_low_priority_non_allowlisted_rule_is_suppressed():
    evaluator = _evaluator()
    event = parse_falco_event({
        **FALCO_PAYLOAD, "rule": "Some routine notice", "priority": "Informational",
    })
    decision = evaluator.evaluate(event)
    assert decision.acquire is False
    assert "below threshold" in decision.reason


def test_excluded_namespace_is_suppressed():
    evaluator = _evaluator(excluded_namespaces=["kube-system", "k8s-fact"])
    payload = {**FALCO_PAYLOAD}
    payload["output_fields"] = {**FALCO_PAYLOAD["output_fields"], "k8s.ns.name": "kube-system"}
    decision = evaluator.evaluate(parse_falco_event(payload))
    assert decision.acquire is False
    assert "excluded" in decision.reason


def test_never_acquire_rule_takes_precedence_over_allowlist():
    """Anti-feedback: the tool's own activity must never induce acquisition."""
    evaluator = _evaluator(
        always_acquire_rules=["Self activity"],
        never_acquire_rules=["Self activity"],
    )
    decision = evaluator.evaluate(parse_falco_event({**FALCO_PAYLOAD, "rule": "Self activity"}))
    assert decision.acquire is False
    assert "never-acquire" in decision.reason


def test_per_pod_cooldown_suppresses_repeats():
    evaluator = _evaluator(per_pod_cooldown_seconds=120)
    event = parse_falco_event(FALCO_PAYLOAD)

    first = evaluator.evaluate(event, now=1000.0)
    assert first.acquire is True

    # A different event on the same pod, inside the cooldown.
    repeat = parse_falco_event({**FALCO_PAYLOAD, "time": "2026-12-08T12:00:30.000000000Z"})
    second = evaluator.evaluate(repeat, now=1030.0)
    assert second.acquire is False
    assert "cooldown" in second.reason

    # Past the cooldown.
    later = parse_falco_event({**FALCO_PAYLOAD, "time": "2026-12-08T12:05:00.000000000Z"})
    third = evaluator.evaluate(later, now=1200.0)
    assert third.acquire is True


def test_duplicate_delivery_is_recognised():
    """Falcosidekick retries; the same event must not be acquired twice."""
    evaluator = _evaluator()
    event = parse_falco_event(FALCO_PAYLOAD)
    assert evaluator.evaluate(event, now=1000.0).acquire is True
    assert evaluator.evaluate(event, now=1001.0).acquire is False


def test_global_rate_limit_applies():
    evaluator = _evaluator(max_acquisitions_per_minute=3, per_pod_cooldown_seconds=0)
    accepted = 0
    for i in range(10):
        payload = {**FALCO_PAYLOAD, "time": f"2026-12-08T12:00:{i:02d}.000000000Z"}
        payload["output_fields"] = {**FALCO_PAYLOAD["output_fields"], "k8s.pod.name": f"pod-{i}"}
        if evaluator.evaluate(parse_falco_event(payload), now=1000.0 + i).acquire:
            accepted += 1
    assert accepted == 3


def test_event_without_pod_identity_is_recorded_as_orphan():
    evaluator = _evaluator()
    decision = evaluator.evaluate(parse_falco_event({
        "rule": "Terminal shell in container", "priority": "Critical", "output_fields": {},
    }))
    assert decision.acquire is False
    assert "orphan" in decision.reason


def test_every_decision_carries_a_reason():
    """A suppression without a reason would leave an unexplained evidential gap."""
    evaluator = _evaluator()
    for priority in ("Emergency", "Warning", "Debug"):
        decision = evaluator.evaluate(parse_falco_event({**FALCO_PAYLOAD, "priority": priority}))
        assert decision.reason and len(decision.reason) > 10


# ---- the evaluation instrument ----------------------------------------


def _complete_assessment(name: str, base_score: int) -> ToolAssessment:
    assessment = ToolAssessment(
        tool_name=name, tool_version="1.0", assessed_by="tester",
        assessment_date="2026-12-08",
    )
    for fsr in DEFAULT_WEIGHTS:
        assessment.score(
            fsr, base_score,
            f"Assessed against {fsr} using the documented criteria and recorded evidence.",
            evidence_reference="Appendix C",
        )
    return assessment


def test_score_requires_substantive_justification():
    """An unjustified score is an opinion, not a measurement."""
    with pytest.raises(ValueError, match="justification"):
        CriterionScore(fsr_id="FSR-1", score=3, justification="good")


def test_score_rejects_out_of_range():
    with pytest.raises(ValueError, match="0-3"):
        CriterionScore(fsr_id="FSR-1", score=7,
                       justification="A sufficiently long justification string here.")


def test_score_rejects_unknown_requirement():
    with pytest.raises(ValueError, match="unknown requirement"):
        CriterionScore(fsr_id="FSR-99", score=1,
                       justification="A sufficiently long justification string here.")


def test_incomplete_assessment_is_refused():
    """A partial row in a comparison table misrepresents the tool."""
    evaluation = ComparativeEvaluation("test")
    partial = ToolAssessment("Partial Tool", "1.0", "tester", "2026-12-08")
    partial.score("FSR-1", 2, "Only one requirement was assessed for this tool, deliberately.")
    with pytest.raises(ValueError, match="incomplete"):
        evaluation.add(partial)


def test_weighted_and_raw_scores_both_available():
    assessment = _complete_assessment("Tool A", 2)
    assert assessment.raw_total() == 20
    assert assessment.raw_percentage() == pytest.approx(66.7, abs=0.1)
    assert assessment.weighted_percentage() == pytest.approx(66.7, abs=0.1)


def test_unrecoverable_failures_are_flagged_separately():
    """A tool can score well overall while failing where failure is irreversible."""
    assessment = ToolAssessment("Mixed Tool", "1.0", "tester", "2026-12-08")
    for fsr in DEFAULT_WEIGHTS:
        score = 0 if fsr in ("FSR-3", "FSR-4") else 3
        assessment.score(fsr, score, f"Scored {score} against {fsr} per the documented criteria.")
    assert set(assessment.unrecoverable_failures()) == {"FSR-3", "FSR-4"}
    assert assessment.raw_percentage() > 70, "overall score conceals the critical failures"


def test_field_wide_gaps_are_identified():
    """A requirement no tool satisfies is a gap in practice, not in any one tool."""
    evaluation = ComparativeEvaluation("field survey")
    for name in ("Tool A", "Tool B", "Tool C"):
        assessment = ToolAssessment(name, "1.0", "tester", "2026-12-08")
        for fsr in DEFAULT_WEIGHTS:
            score = 1 if fsr == "FSR-3" else 3
            assessment.score(fsr, score, f"Scored {score} against {fsr} per the documented criteria.")
        evaluation.add(assessment)

    spread = evaluation.criterion_spread()
    assert spread["FSR-3"]["field_wide_gap"] is True
    assert spread["FSR-1"]["field_wide_gap"] is False
    assert any("state of practice" in f for f in evaluation.narrative_findings())


def test_markdown_matrix_renders_all_requirements():
    evaluation = ComparativeEvaluation("comparison")
    evaluation.add(_complete_assessment("Tool A", 3))
    evaluation.add(_complete_assessment("Tool B", 1))
    matrix = evaluation.markdown_matrix()
    for fsr in DEFAULT_WEIGHTS:
        assert fsr in matrix
    assert "Tool A" in matrix and "Tool B" in matrix
    assert "Weighted %" in matrix


def test_ranking_orders_by_weighted_total():
    evaluation = ComparativeEvaluation("comparison")
    evaluation.add(_complete_assessment("Weak", 1))
    evaluation.add(_complete_assessment("Strong", 3))
    assert [a.tool_name for a in evaluation.ranked()] == ["Strong", "Weak"]


def test_csv_export_is_long_format(tmp_path):
    import csv

    evaluation = ComparativeEvaluation("comparison")
    evaluation.add(_complete_assessment("Tool A", 2))
    evaluation.add(_complete_assessment("Tool B", 1))
    path = evaluation.write_csv(tmp_path / "scores.csv")

    with open(path, newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 20, "two tools times ten requirements"
    assert {"tool_name", "fsr_id", "score", "weighted_score", "justification"} <= set(rows[0])
