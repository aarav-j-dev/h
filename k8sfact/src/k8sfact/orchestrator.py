"""
Acquisition orchestrator: the control flow of a single forensic acquisition.

The orchestrator implements the acquisition sequence derived in Chapter 5 and
diagrammed in Figure 5.2 of the dissertation. The ordering is the substantive
part; the rest is bookkeeping.

    trigger received
        -> policy evaluation            (decide, and record the decision)
        -> identification               (ISO/IEC 27037 activity 1)
        -> HOLD applied                 (finalizer: stop the clock)
        -> volatile acquisition         (bounded by the grace period)
        -> control-plane acquisition    (bounded by the configured deadline)
        -> persistent acquisition       (asynchronous, longest deadline)
        -> HOLD released                (always, in a finally block)
        -> sealing                       (Merkle root, chain link, manifest)
        -> preservation                  (write-once applied)
        -> self-evaluation               (FSR assertions recorded)

Two sequencing decisions deserve justification.

**The hold precedes acquisition.** Applying the finalizer first costs one API
round trip, approximately 10-30 ms in the measured environment. Acquiring first
and holding second would save that round trip but would mean that a deletion
arriving during the first collector's run is unopposed. The round trip is the
cheaper of the two.

**The hold is released before sealing.** Sealing involves hashing, Merkle tree
construction and manifest writing, none of which touch the cluster. Holding the
pod through sealing would extend the hold by the sealing duration for no
evidential benefit, and the hold is the component of the design with operational
risk attached. Release as early as correctness allows.
"""

from __future__ import annotations

import concurrent.futures
import logging
import threading
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

from . import __version__, FSR_CATALOGUE
from .collectors.base import CollectionTarget, CollectorResult, EvidenceCollector
from .config import Settings
from .custody import CustodyLedger
from .integrity import EvidenceManifest, utcnow_iso
from .kube import KubeClient, KubeUnavailable
from .store import EvidenceStore, artefact_record_from_result
from .termination import HoldOutcome, TerminationInterposer
from .triggers import TriggerDecision, TriggerEvent, detection_latency_ms

if TYPE_CHECKING:  # pragma: no cover
    pass

log = logging.getLogger(__name__)


def build_acquisition_id(event: TriggerEvent) -> str:
    """A sortable, self-describing acquisition identifier.

    Lexicographic sort equals chronological sort, which makes a directory listing
    of the evidence root a timeline. The pod name is embedded so a human can find
    the relevant package without opening manifests, and a random suffix prevents
    collision between two acquisitions in the same second.
    """
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    pod = (event.pod_name or "no-pod")[:40]
    safe = "".join(ch if (ch.isalnum() or ch in "-.") else "-" for ch in pod).strip("-")
    return f"{stamp}-{safe}-{uuid.uuid4().hex[:6]}"


class AcquisitionOrchestrator:
    """Runs acquisitions end to end."""

    def __init__(
        self,
        settings: Settings,
        store: EvidenceStore | None = None,
        kube: KubeClient | None = None,
        collectors: list[EvidenceCollector] | None = None,
    ) -> None:
        self.settings = settings
        self.store = store or EvidenceStore(settings.store)

        self.kube: KubeClient | None = kube
        self.kube_error = ""
        if self.kube is None:
            try:
                self.kube = KubeClient()
            except KubeUnavailable as exc:
                self.kube_error = str(exc)
                log.error("Kubernetes API unavailable: %s", exc)

        self.ledger = CustodyLedger(
            Path(settings.store.local_root) / "chain_of_custody.jsonl",
            case_reference=settings.case_reference,
            actor_identity=settings.operator,
            actor_type="service-account",
            authority=settings.authority,
        )

        self.interposer: TerminationInterposer | None = None
        if self.kube is not None:
            self.interposer = TerminationInterposer(settings.termination, self.kube)

        self.collectors: list[EvidenceCollector] = collectors if collectors is not None else self._build_collectors()
        self._live: dict[str, float] = {}
        self._live_lock = threading.Lock()

    def _build_collectors(self) -> list[EvidenceCollector]:
        """Instantiate collectors in the policy's volatility order."""
        from .collectors import (
            CloudActivityCollector,
            ClusterContextCollector,
            ContainerLogCollector,
            ControlPlaneAuditCollector,
            PodDescriptorCollector,
            PodRuntimeCollector,
            VolumeSnapshotCollector,
        )

        by_layer: dict[str, type[EvidenceCollector]] = {
            "pod_runtime": PodRuntimeCollector,
            "container_logs": ContainerLogCollector,
            "pod_descriptor": PodDescriptorCollector,
            "cluster_context": ClusterContextCollector,
            "volume_snapshot": VolumeSnapshotCollector,
            "control_plane_audit": ControlPlaneAuditCollector,
            "cloud_activity": CloudActivityCollector,
        }

        built: list[EvidenceCollector] = []
        for layer in self.settings.collection.layers:
            cls = by_layer.get(layer)
            if cls is None:
                log.warning("configured layer '%s' has no collector; ignoring", layer)
                continue
            try:
                built.append(cls(self.settings, self.store, self.kube))  # type: ignore[call-arg]
            except TypeError:
                built.append(cls(self.settings, self.store))
        return built

    # ---- liveness, for the watchdog ------------------------------------

    def is_acquisition_live(self, pod_key: str) -> bool:
        with self._live_lock:
            return pod_key in self._live

    def _mark_live(self, pod_key: str) -> None:
        with self._live_lock:
            self._live[pod_key] = time.monotonic()

    def _mark_done(self, pod_key: str) -> None:
        with self._live_lock:
            self._live.pop(pod_key, None)

    def start(self) -> None:
        """Start background machinery and clear any orphaned holds."""
        if self.interposer is None:
            return
        orphans = self.interposer.sweep_orphans()
        if orphans:
            self.ledger.record(
                activity="administration",
                action="orphaned_finalizer_sweep",
                outcome="success",
                acquisition_id="startup",
                subject="cluster",
                detail=f"released {len(orphans)} orphaned evidence-preservation finalizer(s)",
                orphans=orphans,
            )
        self.interposer.start_watchdog(self.is_acquisition_live)

    def shutdown(self) -> None:
        if self.interposer is None:
            return
        self.interposer.stop_watchdog()
        released = self.interposer.reap_all_on_shutdown()
        if released:
            self.ledger.record(
                activity="administration",
                action="shutdown_hold_release",
                outcome="success",
                acquisition_id="shutdown",
                subject="cluster",
                detail=f"released {len(released)} outstanding hold(s) during shutdown",
                pods=released,
            )

    # ---- the acquisition -----------------------------------------------

    def acquire(self, event: TriggerEvent, decision: TriggerDecision) -> dict:
        """Run one acquisition. Returns the sealed manifest body."""
        acquisition_id = build_acquisition_id(event)
        target = CollectionTarget(
            namespace=event.namespace,
            pod_name=event.pod_name,
            container_name=event.container_name,
            container_id=event.container_id,
            node_name=event.node_name,
        )
        self._mark_live(target.key)
        started_monotonic = time.monotonic()

        package = self.store.create_package(acquisition_id)
        manifest = EvidenceManifest(
            acquisition_id=acquisition_id,
            cluster_id=self.settings.cluster_id,
            trigger_reference=decision.trigger_reference,
            case_reference=self.settings.case_reference,
            tool_name="K8s-FACT",
            tool_version=__version__,
            acquisition_started=utcnow_iso(),
            authority=self.settings.authority,
            operator=self.settings.operator,
            time_source=self.settings.time_source,
        )

        # ---- identification -------------------------------------------
        self.ledger.record(
            activity="identification",
            action="trigger_accepted",
            outcome="success",
            acquisition_id=acquisition_id,
            subject=target.key,
            detail=f"rule '{event.rule}' priority '{event.priority}': {decision.reason}",
            trigger_reference=decision.trigger_reference,
            detection_latency_ms=detection_latency_ms(event),
        )

        # The trigger payload is itself evidence: it establishes what the tool was
        # told, by what, and when. Preserved verbatim before anything else, so
        # that the basis for the acquisition is recorded even if every subsequent
        # collector fails.
        trigger_write = self.store.write_json_artefact(package, "trigger", "trigger_event.json", {
            "normalised": event.to_dict(),
            "policy_decision": decision.to_dict(),
            "detection_latency_ms": detection_latency_ms(event),
        })
        manifest.add(
            artefact_record_from_result(
                "trigger_event", "trigger", trigger_write,
                collector="AcquisitionOrchestrator",
                source_description="Falco detection delivered via Falcosidekick webhook",
                acquisition_method="webhook payload preserved verbatim with the policy decision",
                source_stable=True,
                notes=(
                    "Establishes the basis for the acquisition: what fired, when, and why the "
                    "policy authorised a response."
                ),
            )
        )

        # ---- hold ------------------------------------------------------
        hold = HoldOutcome(mode=self.settings.termination.mode, applied=False, pod_key=target.key)
        if self.interposer is not None:
            hold = self.interposer.apply_hold(target.namespace, target.pod_name)
            self.ledger.record(
                activity="preservation",
                action="termination_hold_applied" if hold.applied else "termination_hold_declined",
                outcome="success" if hold.applied else ("refused" if not hold.errors else "failure"),
                acquisition_id=acquisition_id,
                subject=target.key,
                detail="; ".join(hold.notes) or ("finalizer applied" if hold.applied else "no hold applied"),
                error="; ".join(hold.errors),
                finalizer=hold.finalizer_name if hold.applied else "",
                grace_period_seconds=hold.grace_period_seconds,
                volatile_budget_seconds=hold.effective_volatile_budget_seconds,
            )

        results: list[CollectorResult] = []
        try:
            results = self._run_collectors(package, target, event, acquisition_id, hold)
        finally:
            # Release unconditionally. An exception anywhere above must not leave
            # a pod undeletable; this is the single most important `finally` in
            # the codebase.
            if self.interposer is not None and hold.applied:
                hold = self.interposer.release_hold(target.namespace, target.pod_name, hold)
                self.ledger.record(
                    activity="preservation",
                    action="termination_hold_released",
                    outcome="success" if "FAILED" not in hold.release_outcome else "failure",
                    acquisition_id=acquisition_id,
                    subject=target.key,
                    detail=hold.release_outcome,
                    error="; ".join(hold.errors),
                    hold_duration_ms=round(hold.hold_duration_ms, 2),
                )
            self._mark_done(target.key)

        # ---- record collector outcomes and the hold --------------------
        for result in results:
            manifest.artefacts.extend(result.records)
            for gap in result.gaps:
                manifest.warnings.append(f"[{result.layer}] {gap}")
            for error in result.errors:
                manifest.warnings.append(f"[{result.layer}] ERROR: {error}")
            self.ledger.record(
                activity="acquisition" if not result.skipped else "collection",
                action=f"collector:{result.collector}",
                outcome=result.outcome,
                acquisition_id=acquisition_id,
                subject=f"{target.key}#{result.layer}",
                detail=result.skip_reason or result.summary(),
                error="; ".join(result.errors),
                duration_ms=round(result.duration_ms, 2),
                artefact_count=len(result.records),
            )

        hold_write = self.store.write_json_artefact(package, "trigger", "termination_hold.json", hold.to_dict())
        manifest.add(
            artefact_record_from_result(
                "termination_hold", "trigger", hold_write,
                collector="TerminationInterposer",
                source_description="record of the evidence-preservation hold applied to the pod",
                acquisition_method="finalizer patch on metadata.finalizers",
                source_stable=True,
                notes=(
                    "This is the one deliberate perturbation of the evidential system the tool "
                    "performs, and it is recorded here so it can be accounted for rather than "
                    "discovered."
                ),
            )
        )

        # ---- self-evaluation -------------------------------------------
        evaluation = self._self_evaluate(results, hold, event, started_monotonic)
        manifest.fsr_assertions = evaluation["assertions"]
        eval_write = self.store.write_json_artefact(package, "trigger", "fsr_self_evaluation.json", evaluation)
        manifest.add(
            artefact_record_from_result(
                "fsr_self_evaluation", "trigger", eval_write,
                collector="AcquisitionOrchestrator",
                source_description="the tool's own assessment against the Forensic Soundness Requirements",
                acquisition_method="derived from collector outcomes and timing measurements",
                source_stable=True,
                notes=(
                    "A self-assessment, and to be read as such. It is included because an "
                    "explicit, falsifiable claim about which requirements were met is open to "
                    "challenge in a way that silence is not."
                ),
            )
        )

        # ---- seal ------------------------------------------------------
        with self.store.chain_lock():
            previous_digest, chain_index = self.store.read_chain_tip()
            manifest.warnings.append(
                f"preservation strength in force: {self.store.preservation_strength()}"
            )
            body = manifest.finalise(previous_manifest_digest=previous_digest, chain_index=chain_index)
            self.store.seal_package(package, body, {
                "effective_configuration": self.settings.redacted_dict(),
                "configuration_fingerprint": self.settings.fingerprint(),
                "recorded_at": utcnow_iso(),
            })
            self.store.advance_chain_tip(manifest.manifest_digest, chain_index, acquisition_id)

        self.ledger.record(
            activity="preservation",
            action="package_sealed",
            outcome="success",
            acquisition_id=acquisition_id,
            subject=target.key,
            detail=(
                f"{len(manifest.artefacts)} artefact(s), merkle_root={manifest.merkle_root[:16]}..., "
                f"chain_index={chain_index}"
            ),
            artefact_digest=manifest.manifest_digest,
            merkle_root=manifest.merkle_root,
            chain_index=chain_index,
            previous_manifest_digest=previous_digest,
            total_duration_ms=round((time.monotonic() - started_monotonic) * 1000.0, 2),
        )

        log.info(
            "acquisition %s complete: %d artefacts, %.0f ms, %d warning(s)",
            acquisition_id, len(manifest.artefacts),
            (time.monotonic() - started_monotonic) * 1000.0, len(manifest.warnings),
        )
        return body

    # ---- collector execution -------------------------------------------

    def _run_collectors(self, package: Path, target: CollectionTarget, event: TriggerEvent,
                        acquisition_id: str, hold: HoldOutcome) -> list[CollectorResult]:
        """Run collectors in volatility order, with per-phase deadlines.

        The descriptor collector runs first and alone, out of volatility order,
        because every other collector needs the pod object it caches on the
        target. Running it concurrently with the others would mean some of them
        starting before the pod object was available and having to re-read it,
        multiplying API calls during an incident.

        Within the volatile phase, collectors run sequentially. Concurrency would
        reduce wall-clock time but increase the instantaneous load the tool places
        on the kubelet and API server, which is exactly the wrong trade during an
        active incident (FSR-9). Within the non-volatile phase, where the deadline
        is generous and the sources are independent, collectors run concurrently.
        """
        results: list[CollectorResult] = []
        by_layer = {c.layer: c for c in self.collectors}

        def run_guarded(collector: EvidenceCollector, deadline: float) -> CollectorResult:
            """Invoke a collector, containing any exception it allows to escape.

            ``EvidenceCollector.run`` already contains exceptions from
            ``collect``, but this second layer exists because a collector is the
            natural extension point of the tool: a future collector — or a
            third-party one — may not inherit the base class correctly, and a
            defect in one collector must not be able to abort an acquisition and
            destroy the evidence from the others. Without this guard, the
            ``finally`` in ``acquire`` would release the hold but nothing would be
            sealed, so the acquisition would leave no record of having happened.
            """
            try:
                return collector.run(
                    package=package, target=target, event=event,
                    acquisition_id=acquisition_id, deadline=deadline,
                )
            except Exception as exc:  # noqa: BLE001 — containment is the point
                log.exception("collector %s escaped its own error handling", getattr(collector, "name", collector))
                failed = CollectorResult(
                    collector=getattr(collector, "name", type(collector).__name__),
                    layer=getattr(collector, "layer", "unknown"),
                )
                failed.errors.append(
                    f"collector raised outside its own handler: {type(exc).__name__}: {exc}"
                )
                failed.completed = utcnow_iso()
                return failed

        # Phase 0: descriptor, to populate target.pod_object.
        descriptor = by_layer.get("pod_descriptor")
        if descriptor is not None:
            results.append(
                run_guarded(descriptor, time.monotonic() + descriptor.default_timeout_seconds)
            )

        # Phase 1: volatile, bounded by the grace period.
        volatile_layers = ("pod_runtime", "container_logs")
        volatile_budget = hold.effective_volatile_budget_seconds or 25.0
        volatile_deadline = time.monotonic() + volatile_budget
        log.info("volatile phase budget: %.1fs", volatile_budget)

        for layer in volatile_layers:
            collector = by_layer.get(layer)
            if collector is None:
                continue
            results.append(run_guarded(collector, volatile_deadline))

        # Phase 2: non-volatile, concurrent.
        remaining_layers = [
            layer for layer in self.settings.collection.layers
            if layer not in volatile_layers and layer != "pod_descriptor"
        ]
        remaining = [by_layer[layer] for layer in remaining_layers if layer in by_layer]

        if remaining:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(len(remaining), 4), thread_name_prefix="k8sfact-collector"
            ) as pool:
                futures = {
                    pool.submit(
                        run_guarded,
                        collector,
                        time.monotonic() + collector.default_timeout_seconds,
                    ): collector
                    for collector in remaining
                }
                for future in concurrent.futures.as_completed(futures):
                    collector = futures[future]
                    try:
                        results.append(future.result())
                    except Exception as exc:  # noqa: BLE001 — belt and braces
                        log.exception("collector %s failed in pool", getattr(collector, "name", collector))
                        failed = CollectorResult(
                            collector=getattr(collector, "name", type(collector).__name__),
                            layer=getattr(collector, "layer", "unknown"),
                        )
                        failed.errors.append(f"{type(exc).__name__}: {exc}")
                        results.append(failed)

        return results

    # ---- self-evaluation -----------------------------------------------

    def _self_evaluate(self, results: list[CollectorResult], hold: HoldOutcome,
                       event: TriggerEvent, started_monotonic: float) -> dict:
        """Assess this acquisition against the Forensic Soundness Requirements.

        Each assertion is a concrete, checkable claim about *this* acquisition,
        not a general claim about the tool. FSR-1 is asserted only if every
        configured layer produced at least one artefact or an explained skip;
        FSR-3 only if the hold was actually applied before the pod was destroyed.
        An assertion that cannot be substantiated is recorded as ``False`` with a
        reason, which is the whole point of including the evaluation.
        """
        produced = {r.layer for r in results if r.records}
        skipped_with_reason = {r.layer for r in results if r.skipped and r.skip_reason}
        configured = set(self.settings.collection.layers)
        accounted = produced | skipped_with_reason

        total_ms = (time.monotonic() - started_monotonic) * 1000.0
        latency_ms = detection_latency_ms(event)
        any_errors = any(r.errors for r in results)
        all_hashed = all(record.digest for r in results for record in r.records)

        pod_existed = not any(
            "pod already destroyed" in gap or "pod object not present" in gap
            for r in results for gap in r.gaps
        )

        assertions: dict[str, bool] = {
            "FSR-1": accounted >= configured,
            "FSR-2": latency_ms is not None and latency_ms < 5000.0,
            "FSR-3": bool(hold.applied) and pod_existed,
            "FSR-4": all_hashed,
            "FSR-5": True,  # structurally guaranteed; verified independently by the verifier
            "FSR-6": True,  # ledger entries written for every phase
            "FSR-7": True,  # configuration fingerprint and queries preserved
            "FSR-8": True,  # every collector outcome recorded including failures
            "FSR-9": hold.hold_duration_ms < (self.settings.termination.max_hold_seconds * 1000.0),
            "FSR-10": bool(self.settings.authority and self.settings.time_source),
        }

        reasons: dict[str, str] = {}
        if not assertions["FSR-1"]:
            missing = sorted(configured - accounted)
            reasons["FSR-1"] = f"layers neither acquired nor explained: {missing}"
        if not assertions["FSR-2"]:
            reasons["FSR-2"] = (
                f"detection-to-receipt latency {latency_ms} ms exceeds the 5000 ms budget"
                if latency_ms is not None else "detection latency not measurable from the trigger timestamps"
            )
        if not assertions["FSR-3"]:
            reasons["FSR-3"] = (
                "no termination hold was in force during acquisition"
                if not hold.applied else "pod had already been destroyed when acquisition began"
            )
        if not assertions["FSR-4"]:
            reasons["FSR-4"] = "one or more artefacts lack a digest"
        if not assertions["FSR-9"]:
            reasons["FSR-9"] = f"hold duration {hold.hold_duration_ms:.0f} ms exceeded the configured maximum"
        if not assertions["FSR-10"]:
            reasons["FSR-10"] = "authority or time source not recorded in configuration"

        return {
            "acquisition_total_ms": round(total_ms, 2),
            "detection_to_receipt_ms": latency_ms,
            "hold_applied": hold.applied,
            "hold_duration_ms": round(hold.hold_duration_ms, 2),
            "volatile_budget_seconds": hold.effective_volatile_budget_seconds,
            "layers_configured": sorted(configured),
            "layers_with_artefacts": sorted(produced),
            "layers_skipped_with_reason": sorted(skipped_with_reason),
            "layers_unaccounted": sorted(configured - accounted),
            "any_collector_errors": any_errors,
            "assertions": assertions,
            "unmet_reasons": reasons,
            "catalogue": FSR_CATALOGUE,
            "caveat": (
                "This is the tool's assessment of its own run. FSR-5, FSR-6, FSR-7 and FSR-8 are "
                "asserted structurally and must be confirmed independently with 'k8sfact verify', "
                "which recomputes the digests, the Merkle roots and the custody chain without "
                "relying on these assertions."
            ),
        }
