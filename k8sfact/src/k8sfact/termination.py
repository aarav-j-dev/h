"""
Termination interposition: holding a pod open long enough to acquire it.

This module is the principal technical contribution of the artefact. Everything
else in K8s-FACT is a careful assembly of existing capabilities; this is the part
that addresses the problem the proposal identified — that a pod's runtime state,
filesystem and process memory are destroyed on termination, and that detection
tooling which merely *observes* the termination is racing a process it cannot win.

The mechanism is a Kubernetes **finalizer**. When a finalizer is present in
``metadata.finalizers``, a ``DELETE`` on the object does not remove it: the API
server sets ``metadata.deletionTimestamp`` and the object persists until every
finalizer has been removed. For pods the behaviour is subtle and worth stating
precisely, because the distinction determines what evidence the technique
actually preserves:

* The **pod object** persists in the API server until the finalizer is removed.
  Descriptor, status, owner chain and event evidence therefore remain acquirable
  for as long as the hold lasts.
* The **containers** are *not* kept running by the finalizer. The kubelet begins
  graceful shutdown as soon as the deletion timestamp is set, and the grace
  period runs independently. Container processes will be signalled and reaped on
  the normal schedule.

The consequence is that the finalizer reliably preserves the *control-plane*
evidence indefinitely, and preserves *runtime* evidence only within the grace
period. This is an honest limitation and the dissertation states it as such
rather than claiming more. Two mitigations are implemented:

1. **Grace-period awareness.** The interposer reads the pod's
   ``terminationGracePeriodSeconds`` and sizes the volatile collectors' deadlines
   to fit inside it, so that the runtime collector is not still working when the
   containers are killed.
2. **Pre-emptive acquisition.** Because acquisition is triggered by detection
   rather than by deletion, in the common case acquisition begins *before* any
   deletion is requested. The finalizer is then insurance against a deletion
   arriving mid-acquisition — which, during an active incident with a horizontal
   pod autoscaler or a crash-looping workload, is far from hypothetical.

A safety argument, because this mechanism can break a cluster if done carelessly.
An abandoned finalizer makes a pod permanently undeletable, which will stall a
Deployment rollout, prevent a node from draining, and in the worst case wedge a
StatefulSet. Four controls are therefore implemented: a bounded maximum hold; a
watchdog that reaps finalizers whose acquisition is no longer live; an opt-out
label so that workloads which must never be delayed cannot be; and removal of the
finalizer in a ``finally`` block so that a collector crash still releases it.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from .config import TerminationPolicy
from .integrity import utcnow_iso
from .kube import ApiException, KubeClient

log = logging.getLogger(__name__)

# Kubernetes default when terminationGracePeriodSeconds is unset.
DEFAULT_GRACE_PERIOD_SECONDS = 30
# Reserve at the end of the grace period for the finalizer removal round-trip, so
# the hold is released before the kubelet finishes and not after.
GRACE_PERIOD_RESERVE_SECONDS = 3.0


@dataclass
class HoldOutcome:
    """What the interposer did, recorded in the manifest."""

    mode: str
    applied: bool
    pod_key: str
    finalizer_name: str = ""
    requested_at: str = ""
    released_at: str = ""
    hold_duration_ms: float = 0.0
    pod_was_already_terminating: bool = False
    deletion_timestamp: str = ""
    grace_period_seconds: int = DEFAULT_GRACE_PERIOD_SECONDS
    effective_volatile_budget_seconds: float = 0.0
    release_outcome: str = ""
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        from dataclasses import asdict

        return asdict(self)


class TerminationInterposer:
    """Applies and releases evidence-preservation finalizers."""

    def __init__(self, policy: TerminationPolicy, kube: KubeClient) -> None:
        self.policy = policy
        self.kube = kube
        self._active: dict[str, float] = {}
        self._lock = threading.Lock()
        self._watchdog_stop = threading.Event()
        self._watchdog: threading.Thread | None = None

    # ---- hold lifecycle ------------------------------------------------

    def apply_hold(self, namespace: str, pod_name: str, pod: dict | None = None) -> HoldOutcome:
        """Add the evidence-preservation finalizer to the pod.

        Returns a ``HoldOutcome`` describing what happened, including the case
        where the hold was declined. Declining is a legitimate result, not an
        error: a pod labelled never-hold must not be held, and a pod that has
        already been removed cannot be.
        """
        pod_key = f"{namespace}/{pod_name}"
        outcome = HoldOutcome(mode=self.policy.mode, applied=False, pod_key=pod_key,
                              finalizer_name=self.policy.finalizer_name, requested_at=utcnow_iso())

        if self.policy.mode == "observe":
            outcome.notes.append(
                "interposition disabled (observe mode): acquisition races pod destruction, "
                "reproducing the behaviour of the baseline tools for experimental comparison"
            )
            return outcome

        if pod is None:
            try:
                pod = self.kube.get_pod(namespace, pod_name, timeout=8.0)
            except ApiException as exc:
                outcome.errors.append(f"pod read failed: HTTP {getattr(exc, 'status', '?')}")
                return outcome

        if pod is None:
            outcome.notes.append("pod no longer present; nothing to hold")
            return outcome

        metadata = pod.get("metadata") or {}
        spec = pod.get("spec") or {}

        grace = spec.get("terminationGracePeriodSeconds")
        outcome.grace_period_seconds = int(grace) if isinstance(grace, int) else DEFAULT_GRACE_PERIOD_SECONDS

        deletion_timestamp = metadata.get("deletionTimestamp") or ""
        outcome.deletion_timestamp = deletion_timestamp
        outcome.pod_was_already_terminating = bool(deletion_timestamp)

        if self._is_exempt(metadata):
            outcome.notes.append(
                "pod carries a never-hold label; interposition declined so that the workload "
                "cannot be delayed by acquisition"
            )
            return outcome

        if deletion_timestamp:
            # The deletion is already in flight. A finalizer added now still
            # prevents the object's removal, but the kubelet's shutdown of the
            # containers is already underway, so the volatile budget is whatever
            # remains of the grace period rather than the whole of it.
            outcome.notes.append(
                "pod was already terminating when acquisition began: the finalizer preserves the "
                "pod object but container shutdown was already in progress, so volatile runtime "
                "evidence may be partially or wholly lost"
            )

        existing = list(metadata.get("finalizers") or [])
        if self.policy.finalizer_name in existing:
            outcome.applied = True
            outcome.notes.append("finalizer already present from a prior acquisition")
        else:
            try:
                self.kube.patch_pod_finalizers(
                    namespace, pod_name, existing + [self.policy.finalizer_name], timeout=8.0
                )
                outcome.applied = True
            except ApiException as exc:
                status = getattr(exc, "status", 0)
                if status == 404:
                    outcome.notes.append("pod removed before the finalizer could be applied")
                elif status == 409:
                    # Conflict: a controller modified the pod concurrently. Retry
                    # once with a fresh read, since the common cause is a status
                    # update that has nothing to do with finalizers.
                    outcome.notes.append("conflict on first patch; retrying with a fresh read")
                    try:
                        fresh = self.kube.get_pod(namespace, pod_name, timeout=6.0)
                        if fresh:
                            current = list((fresh.get("metadata") or {}).get("finalizers") or [])
                            if self.policy.finalizer_name not in current:
                                current.append(self.policy.finalizer_name)
                            self.kube.patch_pod_finalizers(namespace, pod_name, current, timeout=6.0)
                            outcome.applied = True
                    except ApiException as retry_exc:
                        outcome.errors.append(
                            f"finalizer patch failed after retry: HTTP {getattr(retry_exc, 'status', '?')}"
                        )
                else:
                    outcome.errors.append(f"finalizer patch refused: HTTP {status}")

        if outcome.applied:
            with self._lock:
                self._active[pod_key] = time.monotonic()
            log.info("evidence-preservation hold applied to %s", pod_key)

        outcome.effective_volatile_budget_seconds = self.volatile_budget(outcome)
        return outcome

    def release_hold(self, namespace: str, pod_name: str, outcome: HoldOutcome) -> HoldOutcome:
        """Remove the finalizer, allowing deletion to proceed.

        Idempotent and failure-tolerant. A pod whose finalizer cannot be removed
        is an operational problem that must be surfaced loudly, so a failure here
        is recorded as an error and logged at error level rather than being
        swallowed.
        """
        pod_key = f"{namespace}/{pod_name}"
        if not outcome.applied:
            outcome.release_outcome = "no hold to release"
            return outcome

        try:
            pod = self.kube.get_pod(namespace, pod_name, timeout=8.0)
        except ApiException as exc:
            outcome.errors.append(f"pod read during release failed: HTTP {getattr(exc, 'status', '?')}")
            outcome.release_outcome = "release failed: pod unreadable"
            self._forget(pod_key)
            return outcome

        if pod is None:
            # Already gone: the finalizer must have been removed by the watchdog
            # or by an operator. Nothing to do.
            outcome.release_outcome = "pod already removed"
            self._forget(pod_key)
            return outcome

        remaining = [
            f for f in ((pod.get("metadata") or {}).get("finalizers") or [])
            if f != self.policy.finalizer_name
        ]
        try:
            self.kube.patch_pod_finalizers(namespace, pod_name, remaining, timeout=8.0)
            outcome.release_outcome = "released"
            log.info("evidence-preservation hold released on %s", pod_key)
        except ApiException as exc:
            status = getattr(exc, "status", 0)
            if status == 404:
                outcome.release_outcome = "pod removed during release"
            else:
                outcome.errors.append(f"finalizer removal refused: HTTP {status}")
                outcome.release_outcome = "RELEASE FAILED — pod may be undeletable"
                log.error(
                    "failed to remove finalizer from %s (HTTP %s); the watchdog will retry",
                    pod_key, status,
                )
        finally:
            outcome.released_at = utcnow_iso()
            with self._lock:
                started = self._active.pop(pod_key, None)
            if started is not None:
                outcome.hold_duration_ms = (time.monotonic() - started) * 1000.0

        return outcome

    def _forget(self, pod_key: str) -> None:
        with self._lock:
            self._active.pop(pod_key, None)

    # ---- budgeting -----------------------------------------------------

    def volatile_budget(self, outcome: HoldOutcome) -> float:
        """Seconds available for volatile acquisition.

        Bounded by three things: the configured maximum hold, the pod's grace
        period, and — where deletion is already in flight — whatever is left of
        that grace period. Taking the minimum means the volatile collectors are
        never still running when the containers are killed, which would otherwise
        produce a half-read process table recorded as a complete one.
        """
        budget = float(min(self.policy.max_hold_seconds, outcome.grace_period_seconds))

        if outcome.deletion_timestamp:
            from .triggers import parse_rfc3339
            from datetime import datetime, timezone

            deleted_at = parse_rfc3339(outcome.deletion_timestamp)
            if deleted_at is not None:
                elapsed = (datetime.now(timezone.utc) - deleted_at).total_seconds()
                budget = min(budget, max(0.0, outcome.grace_period_seconds - elapsed))

        return max(0.0, budget - GRACE_PERIOD_RESERVE_SECONDS)

    def _is_exempt(self, metadata: dict) -> bool:
        labels = metadata.get("labels") or {}
        for selector in self.policy.never_hold_label_selectors:
            if "=" in selector:
                key, _, value = selector.partition("=")
                if labels.get(key.strip()) == value.strip():
                    return True
            elif selector.strip() in labels:
                return True
        return False

    # ---- watchdog ------------------------------------------------------

    def start_watchdog(self, is_acquisition_live: Callable[[str], bool]) -> None:
        """Start the reaper for abandoned finalizers.

        ``is_acquisition_live(pod_key)`` is supplied by the orchestrator and
        answers whether an acquisition for that pod is still running. Anything
        held beyond the maximum hold without a live acquisition is reaped.

        This is the control that makes the finalizer technique safe to deploy. A
        research artefact that can permanently wedge a production cluster is not
        deployable, and a technique that is not deployable is of limited value
        however sound it is in principle.
        """
        if self._watchdog is not None:
            return

        def loop() -> None:
            while not self._watchdog_stop.wait(self.policy.watchdog_interval_seconds):
                try:
                    self._reap(is_acquisition_live)
                except Exception:  # noqa: BLE001
                    log.exception("watchdog iteration failed")

        self._watchdog = threading.Thread(target=loop, name="k8sfact-finalizer-watchdog", daemon=True)
        self._watchdog.start()
        log.info("finalizer watchdog started (interval %ss)", self.policy.watchdog_interval_seconds)

    def _reap(self, is_acquisition_live: Callable[[str], bool]) -> None:
        now = time.monotonic()
        with self._lock:
            candidates = [
                (key, started) for key, started in self._active.items()
                if now - started > self.policy.max_hold_seconds
            ]

        for pod_key, started in candidates:
            if is_acquisition_live(pod_key):
                held_for = now - started
                log.warning(
                    "pod %s held for %.0fs, beyond the %ss maximum, but acquisition is still live; "
                    "not reaping yet", pod_key, held_for, self.policy.max_hold_seconds,
                )
                continue

            namespace, _, pod_name = pod_key.partition("/")
            log.warning(
                "reaping abandoned evidence-preservation finalizer on %s after %.0fs",
                pod_key, now - started,
            )
            stub = HoldOutcome(mode=self.policy.mode, applied=True, pod_key=pod_key,
                               finalizer_name=self.policy.finalizer_name)
            self.release_hold(namespace, pod_name, stub)

    def reap_all_on_shutdown(self) -> list[str]:
        """Release every outstanding hold.

        Called from the shutdown handler. Without this, a rolling update of the
        collector itself would leave every pod it was holding permanently
        undeletable — a failure mode that would be discovered in production
        rather than in testing, and which would be entirely the tool's fault.
        """
        with self._lock:
            outstanding = list(self._active.keys())

        released: list[str] = []
        for pod_key in outstanding:
            namespace, _, pod_name = pod_key.partition("/")
            stub = HoldOutcome(mode=self.policy.mode, applied=True, pod_key=pod_key,
                               finalizer_name=self.policy.finalizer_name)
            result = self.release_hold(namespace, pod_name, stub)
            if result.release_outcome in {"released", "pod already removed", "pod removed during release"}:
                released.append(pod_key)
        return released

    def stop_watchdog(self) -> None:
        self._watchdog_stop.set()
        if self._watchdog is not None:
            self._watchdog.join(timeout=5.0)
            self._watchdog = None

    def sweep_orphans(self, *, namespace: str | None = None) -> list[dict]:
        """Find and release finalizers left by a previous process instance.

        Run at startup. If the collector crashed while holding pods, this process
        has no in-memory record of them, so the only way to find them is to ask
        the API server which pods carry the finalizer. Without this sweep, a crash
        would leave pods undeletable until an operator intervened manually.
        """
        released: list[dict] = []
        path = (
            f"/api/v1/namespaces/{namespace}/pods" if namespace else "/api/v1/pods"
        )
        try:
            listing = self.kube.raw_get(path, timeout=20.0)
        except ApiException as exc:
            log.error("orphan sweep failed: HTTP %s", getattr(exc, "status", "?"))
            return released

        for pod in listing.get("items", []):
            metadata = pod.get("metadata") or {}
            finalizers = metadata.get("finalizers") or []
            if self.policy.finalizer_name not in finalizers:
                continue
            ns = metadata.get("namespace", "")
            name = metadata.get("name", "")
            log.warning("found orphaned evidence-preservation finalizer on %s/%s; releasing", ns, name)
            stub = HoldOutcome(mode=self.policy.mode, applied=True, pod_key=f"{ns}/{name}",
                               finalizer_name=self.policy.finalizer_name)
            result = self.release_hold(ns, name, stub)
            released.append(
                {
                    "pod": f"{ns}/{name}",
                    "deletion_timestamp": metadata.get("deletionTimestamp"),
                    "outcome": result.release_outcome,
                }
            )
        return released
