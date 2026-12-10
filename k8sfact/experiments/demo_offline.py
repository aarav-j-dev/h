#!/usr/bin/env python3
"""
Offline demonstration of the full K8s-FACT pipeline.

Runs the entire acquisition-to-verification pipeline against the in-memory test
cluster, with no real Kubernetes required. It exists so that the pipeline can be
demonstrated — on a laptop, in the viva, at the point in the dissertation where a
reader wants to see that the thing actually works — without standing up AKS or
Minikube first.

It is explicitly NOT part of the experimental results. It uses the test double,
so it demonstrates that the orchestration, sealing, chaining and verification
logic are correct; it does not demonstrate behaviour against a real API server,
which the Chapter 6 Minikube and AKS runs do. The script prints that distinction
so it cannot be mistaken for an experimental result.

Usage:
    python experiments/demo_offline.py [--evidence-root DIR]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Make the test double importable without installing the tests as a package.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "src"))

from fake_cluster import FakeApiException, FakeCluster, make_fake_kube  # noqa: E402

from k8sfact.config import Settings  # noqa: E402
from k8sfact.orchestrator import AcquisitionOrchestrator  # noqa: E402
from k8sfact.store import EvidenceStore  # noqa: E402
from k8sfact.triggers import TriggerDecision, TriggerEvent  # noqa: E402
from k8sfact.verify import format_report, verify_evidence_root  # noqa: E402


def _patch_exception_types() -> None:
    import k8sfact.collectors.k8s_api as k8s_api_mod
    import k8sfact.collectors.runtime as runtime_mod
    import k8sfact.collectors.velero as velero_mod
    import k8sfact.kube as kube_mod
    import k8sfact.termination as termination_mod

    for module in (k8s_api_mod, runtime_mod, velero_mod, kube_mod, termination_mod):
        module.ApiException = FakeApiException  # type: ignore[attr-defined]


def _event(namespace: str, pod: str, rule: str, offset: int) -> TriggerEvent:
    return TriggerEvent(
        rule=rule,
        priority="Warning",
        message=f"demonstration detection on {namespace}/{pod}",
        event_time=f"2026-12-08T12:0{offset}:00.000000000Z",
        received_time=f"2026-12-08T12:0{offset}:00.150000000Z",
        pod_name=pod,
        namespace=namespace,
        node_name="node-1",
        raw={"rule": rule, "demonstration": True},
    )


def _decision(event: TriggerEvent) -> TriggerDecision:
    return TriggerDecision(
        acquire=True, reason="demonstration acquisition", rule=event.rule,
        priority=event.priority, pod_key=event.pod_key, trigger_reference=event.reference(),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline pipeline demonstration (uses a test double)")
    parser.add_argument("--evidence-root", default=str(ROOT / "demo_evidence"))
    args = parser.parse_args(argv)

    print("=" * 78)
    print("K8s-FACT OFFLINE PIPELINE DEMONSTRATION")
    print("=" * 78)
    print("This runs against an IN-MEMORY test cluster, not a real one.")
    print("It demonstrates that acquisition, sealing, chaining and verification")
    print("are correct. It is NOT an experimental result — see Chapter 6 for runs")
    print("against Minikube and AKS.\n")

    _patch_exception_types()

    cluster = FakeCluster()
    cluster.add_pod("payments", "payments-api-7d9f8b", containers=["api", "sidecar"],
                    env={"LOG_LEVEL": "info", "DB_PASSWORD": "this-value-must-be-redacted"},
                    pvcs=["payments-data"])
    cluster.add_pod("payments", "worker-crashloop", containers=["worker"], restart_count=4)
    cluster.add_pod("default", "privileged-pod", containers=["tool"], privileged=True)
    cluster.grant_cluster_admin("payments", "default")

    settings = Settings()
    settings.case_reference = "GREENWICH-MSC-DEMO"
    settings.cluster_id = "offline-demo-cluster"
    settings.store.local_root = args.evidence_root
    settings.store.set_read_only_after_seal = False
    settings.collection.enable_volume_snapshot = False
    settings.collection.enable_node_collector = False

    # Clear any previous demo run.
    import shutil
    shutil.rmtree(args.evidence_root, ignore_errors=True)

    kube, _ = make_fake_kube(cluster)
    orch = AcquisitionOrchestrator(settings, store=EvidenceStore(settings.store), kube=kube)

    acquisitions = [
        ("payments", "payments-api-7d9f8b", "Terminal shell in container"),
        ("payments", "worker-crashloop", "Read sensitive file untrusted"),
        ("default", "privileged-pod", "Launch Privileged Container"),
    ]

    print("-" * 78)
    print("Running acquisitions")
    print("-" * 78)
    for i, (namespace, pod, rule) in enumerate(acquisitions):
        event = _event(namespace, pod, rule, i)
        manifest = orch.acquire(event, _decision(event))
        unmet = [k for k, v in (manifest.get("fsr_assertions") or {}).items() if not v]
        print(f"\n[{i + 1}] {namespace}/{pod}")
        print(f"    rule           : {rule}")
        print(f"    acquisition_id : {manifest['acquisition_id']}")
        print(f"    artefacts      : {len(manifest['artefacts'])}")
        print(f"    chain_index    : {manifest['chain_index']}")
        print(f"    merkle_root    : {manifest['merkle_root'][:32]}...")
        print(f"    FSR not met    : {', '.join(sorted(unmet)) if unmet else 'none'}")
        if manifest.get("warnings"):
            print(f"    documented gaps: {len(manifest['warnings'])}")

    print("\n" + "-" * 78)
    print("Verifying the evidence root (integrity, chain and custody)")
    print("-" * 78)
    report = verify_evidence_root(args.evidence_root)
    print(format_report(report, verbose=False))

    print("\n" + "-" * 78)
    print("Demonstrating tamper detection")
    print("-" * 78)
    # Alter one artefact and re-verify, to show the verifier catches it. A byte
    # is flipped in place rather than appended, because a trailing-byte change to
    # a gzip member can be ignored by a decompressor and would not demonstrate
    # anything; an in-place change alters the plaintext the digest commits to.
    first_package = sorted(p for p in Path(args.evidence_root).iterdir() if p.is_dir())[0]
    target = next((c for c in (first_package / "artefacts").rglob("*") if c.is_file()), None)
    if target is not None:
        original = bytearray(target.read_bytes())
        if original:
            flip_at = len(original) // 2
            original[flip_at] ^= 0x01  # flip one bit, the smallest possible tamper
            backup = target.read_bytes()
            target.write_bytes(bytes(original))
            print(f"Flipped one bit in: {target.relative_to(args.evidence_root)}")
            reverify = verify_evidence_root(args.evidence_root)
            print(f"Re-verification verdict: {'PASS' if reverify['overall_valid'] else 'FAIL (as expected)'}")
            for finding in reverify["findings"][:2]:
                print(f"  - {finding}")
            target.write_bytes(backup)  # restore so the demo is repeatable
            restored = verify_evidence_root(args.evidence_root)
            print(f"After restoring the bit, verdict: {'PASS (as expected)' if restored['overall_valid'] else 'FAIL'}")

    print("\n" + "=" * 78)
    print(f"Evidence packages written to: {args.evidence_root}")
    print("Inspect a manifest with:  cat <acquisition-id>/manifest.json | python -m json.tool")
    print("Verify from the CLI with: k8sfact verify", args.evidence_root)
    print("=" * 78)
    return 0


if __name__ == "__main__":
    sys.exit(main())
