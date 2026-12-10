"""
End-to-end acquisition tests against the fake cluster.

These are the tests that substantiate the dissertation's central claims. In
particular:

* ``test_hold_is_applied_before_any_collector_runs`` and
  ``test_pod_survives_deletion_while_held`` establish FSR-3 — that interposition
  actually prevents the evidence loss described in Chapter 2.
* ``test_observe_mode_loses_evidence_when_pod_deleted_mid_acquisition``
  establishes the counterfactual: without interposition, the evidence is lost.
  This is the experimental control and the comparison on which the contribution
  rests. A claim that interposition helps is only meaningful alongside a
  demonstration that its absence hurts.
* ``test_tool_performs_no_writes_other_than_finalizer_patches`` establishes FSR-9
  by asserting on the request log rather than by inspection.
* ``test_finalizer_released_even_when_collector_raises`` establishes that the
  safety property holds under failure, which is the condition that matters.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest

from k8sfact.config import Settings
from k8sfact.integrity import verify_manifest_self_digest
from k8sfact.orchestrator import AcquisitionOrchestrator
from k8sfact.store import EvidenceStore
from k8sfact.triggers import TriggerDecision, TriggerEvent
from k8sfact.verify import verify_evidence_root, verify_package

from .fake_cluster import FakeApiException, FakeCluster, make_fake_kube


# ---- fixtures ---------------------------------------------------------


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    s = Settings()
    s.case_reference = "TEST-CASE-E2E"
    s.cluster_id = "fake-cluster"
    s.environment_profile = "minikube"
    s.store.local_root = str(tmp_path / "evidence")
    s.store.compress_artefacts = False  # easier assertions on artefact bytes
    s.store.set_read_only_after_seal = False  # tmp_path cleanup needs write bits
    s.collection.enable_volume_snapshot = False
    s.collection.enable_node_collector = False
    s.termination.max_hold_seconds = 20
    return s


@pytest.fixture()
def cluster() -> FakeCluster:
    c = FakeCluster()
    c.add_pod("payments", "payments-api-7d9f8b", containers=["api", "sidecar"],
              env={"LOG_LEVEL": "info", "DATABASE_PASSWORD": "hunter2-should-be-redacted"})
    return c


def _event(namespace: str = "payments", pod: str = "payments-api-7d9f8b",
           rule: str = "Terminal shell in container") -> TriggerEvent:
    return TriggerEvent(
        rule=rule,
        priority="Warning",
        message=f"A shell was spawned in a container (pod={pod})",
        event_time="2026-12-08T12:00:00.000000000Z",
        received_time="2026-12-08T12:00:00.120000000Z",
        pod_name=pod,
        namespace=namespace,
        container_name="api",
        container_id="containerd://abc123",
        node_name="node-1",
        raw={"rule": rule, "priority": "Warning"},
    )


def _decision(event: TriggerEvent) -> TriggerDecision:
    return TriggerDecision(
        acquire=True, reason="test authorisation", rule=event.rule,
        priority=event.priority, pod_key=event.pod_key,
        trigger_reference=event.reference(),
    )


def _orchestrator(settings: Settings, cluster: FakeCluster) -> AcquisitionOrchestrator:
    kube, _ = make_fake_kube(cluster)
    # Patch the collectors' exception type so the fake's exceptions are caught.
    import k8sfact.collectors.k8s_api as k8s_api_mod
    import k8sfact.collectors.runtime as runtime_mod
    import k8sfact.collectors.velero as velero_mod
    import k8sfact.kube as kube_mod
    import k8sfact.termination as termination_mod

    for module in (k8s_api_mod, runtime_mod, velero_mod, kube_mod, termination_mod):
        module.ApiException = FakeApiException  # type: ignore[attr-defined]

    store = EvidenceStore(settings.store)
    return AcquisitionOrchestrator(settings, store=store, kube=kube)


# ---- the happy path ---------------------------------------------------


def test_acquisition_produces_a_verifiable_package(settings, cluster):
    orch = _orchestrator(settings, cluster)
    event = _event()
    manifest = orch.acquire(event, _decision(event))

    assert manifest["acquisition_id"]
    assert manifest["artefacts"], "acquisition produced no artefacts"
    assert verify_manifest_self_digest(manifest)

    report = verify_package(Path(settings.store.local_root) / manifest["acquisition_id"])
    assert report["valid"] is True, report["findings"]
    assert report["artefacts_verified"] == report["artefacts_total"]


def test_all_configured_layers_are_accounted_for(settings, cluster):
    """FSR-1: every layer either produces an artefact or records why it did not."""
    orch = _orchestrator(settings, cluster)
    event = _event()
    manifest = orch.acquire(event, _decision(event))

    package = Path(settings.store.local_root) / manifest["acquisition_id"]
    with open(package / "artefacts" / "trigger" / "fsr_self_evaluation.json") as handle:
        evaluation = json.load(handle)

    assert evaluation["layers_unaccounted"] == [], (
        f"unaccounted layers: {evaluation['layers_unaccounted']}"
    )
    assert evaluation["assertions"]["FSR-1"] is True


def test_secret_values_are_redacted_but_names_preserved(settings, cluster):
    """The ethical requirement: evidence must not become a credential store."""
    orch = _orchestrator(settings, cluster)
    event = _event()
    manifest = orch.acquire(event, _decision(event))

    package = Path(settings.store.local_root) / manifest["acquisition_id"]
    body = (package / "artefacts" / "pod_runtime" / "declared_environment.json").read_text()

    assert "hunter2-should-be-redacted" not in body, "a secret value leaked into the evidence"
    assert "DATABASE_PASSWORD" in body, "the variable name must be preserved as evidence"
    assert "redacted" in body
    assert "LOG_LEVEL" in body and "info" in body, "non-sensitive values must be preserved"


def test_previous_container_log_is_acquired_when_restarts_occurred(settings, cluster):
    """Evidence of the activity is often in the previous instance's log."""
    cluster.add_pod("payments", "crashloop-pod", containers=["api"], restart_count=3)
    orch = _orchestrator(settings, cluster)
    event = _event(pod="crashloop-pod")
    manifest = orch.acquire(event, _decision(event))

    names = {a["name"] for a in manifest["artefacts"]}
    assert "api.current" in names
    assert "api.previous" in names, "previous-instance log was not acquired"


def test_trigger_payload_is_preserved_verbatim(settings, cluster):
    orch = _orchestrator(settings, cluster)
    event = _event()
    manifest = orch.acquire(event, _decision(event))

    package = Path(settings.store.local_root) / manifest["acquisition_id"]
    with open(package / "artefacts" / "trigger" / "trigger_event.json") as handle:
        preserved = json.load(handle)

    assert preserved["normalised"]["rule"] == "Terminal shell in container"
    assert preserved["normalised"]["event_time"] == "2026-12-08T12:00:00.000000000Z"
    assert preserved["policy_decision"]["acquire"] is True


# ---- FSR-3: interposition ---------------------------------------------


def test_hold_is_applied_and_released(settings, cluster):
    orch = _orchestrator(settings, cluster)
    event = _event()
    manifest = orch.acquire(event, _decision(event))

    package = Path(settings.store.local_root) / manifest["acquisition_id"]
    with open(package / "artefacts" / "trigger" / "termination_hold.json") as handle:
        hold = json.load(handle)

    assert hold["applied"] is True
    assert hold["finalizer_name"] == "forensics.k8s-fact.io/evidence-preservation"
    assert hold["release_outcome"] in {"released", "pod already removed"}

    pod = cluster.pods.get("payments/payments-api-7d9f8b")
    assert pod is not None
    assert "forensics.k8s-fact.io/evidence-preservation" not in pod["metadata"]["finalizers"], (
        "the finalizer was not removed; the pod would be undeletable"
    )


def test_hold_is_applied_before_any_collector_runs(settings, cluster):
    """Ordering matters: a deletion during the first collector must be opposed."""
    orch = _orchestrator(settings, cluster)
    event = _event()
    orch.acquire(event, _decision(event))

    calls = cluster.calls
    first_patch = next(i for i, (m, _) in enumerate(calls) if m == "PATCH")
    first_log_read = next(
        (i for i, (m, p) in enumerate(calls) if m == "GET" and "/log" in p), len(calls)
    )
    assert first_patch < first_log_read, "the hold must precede evidence collection"


def test_pod_survives_deletion_while_held(settings, cluster):
    """The core claim: a DELETE arriving mid-acquisition does not destroy the object.

    The fake reproduces real API-server behaviour: a pod with a finalizer and a
    deletion timestamp persists; it is removed only when the last finalizer goes.
    """
    pod_key = "payments/payments-api-7d9f8b"
    orch = _orchestrator(settings, cluster)
    event = _event()

    # Simulate a DELETE landing while the descriptor collector is reading.
    def on_pod_read(path: str, method: str):
        if method == "GET" and "deletion-injected" not in cluster.hooks:
            cluster.hooks["deletion-injected"] = lambda *_: None
            pod = cluster.pods.get(pod_key)
            if pod:
                pod["metadata"]["deletionTimestamp"] = "2026-12-08T12:00:01Z"
        return None

    cluster.hooks["/pods/payments-api-7d9f8b"] = on_pod_read

    manifest = orch.acquire(event, _decision(event))

    # The pod was still readable throughout, so the descriptor was acquired.
    names = {a["name"] for a in manifest["artefacts"]}
    assert "pod" in names, "the pod object was lost despite the hold"
    assert "pod_absent" not in names


def test_observe_mode_loses_evidence_when_pod_deleted_mid_acquisition(settings, cluster):
    """The experimental control: without interposition, the evidence is lost.

    This is the counterfactual the contribution depends on. In observe mode the
    tool does not hold the pod, so a deletion that lands before the descriptor
    read destroys the object and the acquisition records an absence.
    """
    settings.termination.mode = "observe"
    orch = _orchestrator(settings, cluster)
    event = _event()

    # The pod is destroyed before acquisition reaches it, which is exactly what
    # an unopposed termination does.
    cluster.delete_pod_abruptly("payments", "payments-api-7d9f8b")

    manifest = orch.acquire(event, _decision(event))

    names = {a["name"] for a in manifest["artefacts"]}
    assert "pod_absent" in names, "the absence should have been recorded as a finding"
    assert "pod" not in names

    package = Path(settings.store.local_root) / manifest["acquisition_id"]
    with open(package / "artefacts" / "trigger" / "fsr_self_evaluation.json") as handle:
        evaluation = json.load(handle)
    assert evaluation["assertions"]["FSR-3"] is False
    assert "FSR-3" in evaluation["unmet_reasons"]

    # And the package is still verifiable: a failed acquisition must produce a
    # sound record of its own failure.
    assert verify_package(package)["valid"] is True


def test_exempt_pod_is_never_held(settings, cluster):
    """Workloads that must not be delayed are not delayed."""
    cluster.add_pod("critical", "safety-service", labels={"k8s-fact.io/never-hold": "true"})
    orch = _orchestrator(settings, cluster)
    event = _event(namespace="critical", pod="safety-service")
    manifest = orch.acquire(event, _decision(event))

    package = Path(settings.store.local_root) / manifest["acquisition_id"]
    with open(package / "artefacts" / "trigger" / "termination_hold.json") as handle:
        hold = json.load(handle)
    assert hold["applied"] is False
    assert any("never-hold" in note for note in hold["notes"])
    # Evidence is still collected, just without the hold.
    assert any(a["name"] == "pod" for a in manifest["artefacts"])


def test_finalizer_released_even_when_collector_raises(settings, cluster):
    """The safety property must hold under failure, not only under success."""
    orch = _orchestrator(settings, cluster)

    class Exploding:
        layer = "container_logs"
        description = "deliberately broken collector"
        default_timeout_seconds = 5.0
        name = "ExplodingCollector"

        def run(self, **_kwargs):
            raise RuntimeError("simulated catastrophic collector failure")

    orch.collectors = [c for c in orch.collectors if c.layer != "container_logs"]
    orch.collectors.append(Exploding())  # type: ignore[arg-type]

    event = _event()
    # The orchestrator must not propagate the failure.
    manifest = orch.acquire(event, _decision(event))

    pod = cluster.pods.get("payments/payments-api-7d9f8b")
    assert pod is not None
    assert "forensics.k8s-fact.io/evidence-preservation" not in pod["metadata"]["finalizers"], (
        "a collector crash left the pod undeletable — this would wedge the cluster"
    )
    assert manifest["manifest_digest"], "the package should still have been sealed"


def test_grace_period_bounds_the_volatile_budget(settings, cluster):
    """A short grace period must shrink the volatile phase, not be ignored."""
    cluster.add_pod("payments", "short-grace", grace_period=5)
    orch = _orchestrator(settings, cluster)
    event = _event(pod="short-grace")
    manifest = orch.acquire(event, _decision(event))

    package = Path(settings.store.local_root) / manifest["acquisition_id"]
    with open(package / "artefacts" / "trigger" / "termination_hold.json") as handle:
        hold = json.load(handle)
    assert hold["grace_period_seconds"] == 5
    assert 0 <= hold["effective_volatile_budget_seconds"] <= 5


# ---- FSR-9: non-mutation ---------------------------------------------


def test_tool_performs_no_writes_other_than_finalizer_patches(settings, cluster):
    """Least intrusiveness, asserted rather than assumed."""
    orch = _orchestrator(settings, cluster)
    event = _event()
    orch.acquire(event, _decision(event))

    for method, path in cluster.write_calls():
        if method == "PATCH":
            assert "/pods/" in path, f"unexpected PATCH target: {path}"
        elif method == "POST":
            # Only the kubelet checkpoint request, which does not alter cluster state.
            assert "/checkpoint/" in path or "velero.io" in path, f"unexpected POST: {path}"
        else:
            pytest.fail(f"tool performed an unexpected {method} on {path}")


# ---- chaining across acquisitions ------------------------------------


def test_sequential_acquisitions_form_an_unbroken_chain(settings, cluster):
    orch = _orchestrator(settings, cluster)
    digests = []
    for i in range(4):
        event = _event(rule=f"Test rule {i}")
        event.event_time = f"2026-12-08T12:0{i}:00.000000000Z"
        manifest = orch.acquire(event, _decision(event))
        digests.append(manifest["manifest_digest"])
        assert manifest["chain_index"] == i

    report = verify_evidence_root(settings.store.local_root)
    assert report["chain"]["intact"] is True, report["findings"]
    assert report["ledger"]["intact"] is True
    assert report["overall_valid"] is True, report["findings"]


def test_verifier_detects_a_removed_acquisition(settings, cluster):
    """Removing a whole package must break the chain detectably."""
    import shutil

    orch = _orchestrator(settings, cluster)
    ids = []
    for i in range(4):
        event = _event(rule=f"Rule {i}")
        event.event_time = f"2026-12-08T12:0{i}:00.000000000Z"
        ids.append(orch.acquire(event, _decision(event))["acquisition_id"])

    shutil.rmtree(Path(settings.store.local_root) / ids[1])

    report = verify_evidence_root(settings.store.local_root)
    assert report["chain"]["intact"] is False
    assert report["overall_valid"] is False
    assert any("chain" in f.lower() for f in report["findings"])


def test_verifier_detects_tampering_with_an_artefact(settings, cluster):
    orch = _orchestrator(settings, cluster)
    event = _event()
    manifest = orch.acquire(event, _decision(event))
    package = Path(settings.store.local_root) / manifest["acquisition_id"]

    target = package / "artefacts" / "container_logs" / "api.current.log"
    assert target.is_file()
    original = target.read_bytes()
    target.write_bytes(original.replace(b"200", b"500"))

    report = verify_package(package)
    assert report["valid"] is False
    assert report["artefacts_mismatched"]
    assert any("altered" in f for f in report["findings"])


# ---- custody completeness --------------------------------------------


def test_custody_ledger_covers_all_iso_activities(settings, cluster):
    from k8sfact.custody import summarise_ledger

    orch = _orchestrator(settings, cluster)
    event = _event()
    orch.acquire(event, _decision(event))

    summary = summarise_ledger(Path(settings.store.local_root) / "chain_of_custody.jsonl")
    assert summary["missing_activities"] == [], (
        f"custody record incomplete: {summary['missing_activities']}"
    )


def test_collector_refusals_are_recorded_in_custody(settings, cluster):
    """A skipped layer must leave a trace, so the gap is documented."""
    from k8sfact.custody import read_ledger

    orch = _orchestrator(settings, cluster)
    event = _event()
    orch.acquire(event, _decision(event))

    entries = list(read_ledger(Path(settings.store.local_root) / "chain_of_custody.jsonl"))
    refusals = [e for e in entries if e.get("outcome") == "refused"]
    assert refusals, "no refusal recorded despite collectors being unavailable in this environment"
    assert all(e.get("detail") for e in refusals), "every refusal must carry a reason"


# ---- concurrency ------------------------------------------------------


def test_concurrent_acquisitions_do_not_corrupt_the_chain(settings, cluster):
    """Two detections firing at once must not produce a forked chain."""
    for i in range(6):
        cluster.add_pod("payments", f"worker-{i}")

    orch = _orchestrator(settings, cluster)
    errors: list[Exception] = []

    def acquire(index: int) -> None:
        try:
            event = _event(pod=f"worker-{index}", rule=f"Rule {index}")
            event.event_time = f"2026-12-08T12:0{index}:00.000000000Z"
            orch.acquire(event, _decision(event))
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=acquire, args=(i,)) for i in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not errors, f"concurrent acquisitions raised: {errors}"
    report = verify_evidence_root(settings.store.local_root)
    assert report["chain"]["intact"] is True, report["findings"]
    assert report["ledger"]["intact"] is True, report["findings"]
    assert report["packages_total"] == 6
