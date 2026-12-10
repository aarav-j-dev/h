"""
Volume snapshot collector: persistent state via Velero.

Where a pod mounts PersistentVolumeClaims, the data on those volumes survives the
pod but is not necessarily preserved in the state it was in at the time of the
incident — the volume may be reattached to a replacement pod which then continues
writing to it. Capturing a point-in-time snapshot at the moment of detection is
therefore necessary for the persistent layer in the same way that checkpointing is
necessary for the volatile layer.

Velero is used rather than driving the CSI snapshot API directly. The reasons are
practical and are defended in Chapter 5: Velero already abstracts over the
provider-specific snapshot implementations, already records its own backup
metadata, and is the tool the proposal identified as in industry use for this
purpose. Driving CSI directly would have produced a tool coupled to a specific
storage driver.

A limitation stated plainly: a Velero backup is **not** an atomic snapshot of the
pod and its volumes together. The volume snapshot is taken at some point after
the backup is requested, and the pod continues running until the finalizer is
released. There is therefore a window in which the volume content and the
captured runtime state are not mutually consistent. The width of that window is
measured and reported, because an unquantified consistency gap is a far weaker
position than a quantified one.
"""

from __future__ import annotations

import logging
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

from ..kube import ApiException, KubeClient, KubeUnavailable
from ..integrity import utcnow_iso
from ..store import artefact_record_from_result
from .base import CollectionTarget, CollectorResult, EvidenceCollector

if TYPE_CHECKING:  # pragma: no cover
    from ..config import Settings
    from ..store import EvidenceStore
    from ..triggers import TriggerEvent

log = logging.getLogger(__name__)

VELERO_GROUP = "velero.io"
VELERO_VERSION = "v1"
VELERO_BACKUPS = "backups"

TERMINAL_PHASES = {"Completed", "Failed", "PartiallyFailed", "FailedValidation"}


class VolumeSnapshotCollector(EvidenceCollector):
    """Request and attest a Velero backup covering the pod's persistent volumes."""

    layer = "volume_snapshot"
    description = "Point-in-time snapshot of mounted PersistentVolumeClaims via Velero"
    # Longer deadline: a snapshot is an asynchronous cloud operation. This runs
    # after the volatile collectors precisely so that waiting on it cannot cost
    # the volatile evidence.
    default_timeout_seconds = 180.0

    def __init__(self, settings: "Settings", store: "EvidenceStore", kube: KubeClient | None = None) -> None:
        super().__init__(settings, store)
        self._kube = kube
        self._kube_error = ""
        if self._kube is None:
            try:
                self._kube = KubeClient()
            except KubeUnavailable as exc:
                self._kube_error = str(exc)

    def is_available(self) -> tuple[bool, str]:
        if not self.settings.collection.enable_volume_snapshot:
            return False, "volume snapshotting disabled by configuration"
        if self._kube is None:
            return False, f"Kubernetes API unavailable: {self._kube_error}"
        try:
            self._kube.raw_get(
                f"/apis/{VELERO_GROUP}/{VELERO_VERSION}/namespaces/"
                f"{self.settings.collection.velero_namespace}/{VELERO_BACKUPS}",
                timeout=6.0,
                query={"limit": "1"},
            )
        except ApiException as exc:
            status = getattr(exc, "status", 0)
            if status == 404:
                return False, (
                    "Velero CRDs not present in the cluster; persistent-volume snapshotting "
                    "unavailable in this environment profile"
                )
            if status in (401, 403):
                return False, "collector service account not permitted to create Velero Backup objects"
            return False, f"Velero availability check failed: HTTP {status}"
        except Exception as exc:  # noqa: BLE001
            return False, f"Velero availability check failed: {type(exc).__name__}"
        return True, ""

    @property
    def kube(self) -> KubeClient:
        assert self._kube is not None
        return self._kube

    def collect(self, *, package: Path, target: CollectionTarget, event: "TriggerEvent",
                acquisition_id: str, deadline: float) -> CollectorResult:
        result = self._result()
        pod = target.pod_object

        claims = self._mounted_claims(pod) if pod else []
        if not claims:
            # No PVCs means nothing to snapshot. Recorded as a positive finding,
            # not a gap: "this workload held no persistent state" is a useful
            # conclusion, and silence would leave a reviewer unsure whether the
            # collector ran.
            write = self.store.write_json_artefact(package, self.layer, "no_persistent_volumes.json", {
                "namespace": target.namespace,
                "pod_name": target.pod_name,
                "observation": "pod mounts no PersistentVolumeClaims",
                "implication": (
                    "All writable state was in the container's ephemeral layer and is destroyed "
                    "with the pod; no persistent-volume evidence exists for this workload."
                ),
                "recorded_at": utcnow_iso(),
            })
            result.records.append(
                artefact_record_from_result(
                    "no_persistent_volumes", self.layer, write,
                    collector=self.name,
                    source_description="pod volume specification",
                    acquisition_method="static analysis of the pod spec",
                    source_stable=True,
                    notes="Positive record that there was no persistent state to acquire.",
                )
            )
            return result

        backup_name = f"k8sfact-{acquisition_id[:24]}-{uuid.uuid4().hex[:6]}".lower()[:63]
        requested_at = utcnow_iso()
        request_monotonic = time.monotonic()

        body = self._backup_manifest(backup_name, target, claims, acquisition_id, event)
        try:
            created = self.kube.api.call_api(
                f"/apis/{VELERO_GROUP}/{VELERO_VERSION}/namespaces/"
                f"{self.settings.collection.velero_namespace}/{VELERO_BACKUPS}",
                "POST",
                body=body,
                auth_settings=["BearerToken"],
                response_type="object",
                _request_timeout=min(15.0, self._remaining(deadline)),
            )
            created_obj = created[0] if isinstance(created, tuple) else created
        except ApiException as exc:
            result.errors.append(
                f"Velero Backup creation refused: HTTP {getattr(exc, 'status', '?')}"
            )
            result.gaps.append(
                "persistent-volume snapshot not taken; volume content at incident time "
                "is not preserved and may since have been overwritten"
            )
            return result

        # Record the request immediately, before waiting. If the collector is
        # killed during the wait, the evidence package still documents that a
        # snapshot was requested and under what name, so the investigator can find
        # it in Velero afterwards.
        write = self.store.write_json_artefact(package, self.layer, "velero_backup_request.json", {
            "backup_name": backup_name,
            "requested_at": requested_at,
            "request_body": body,
            "created_object": created_obj,
            "claims_covered": claims,
        })
        result.records.append(
            artefact_record_from_result(
                "velero_backup_request", self.layer, write,
                collector=self.name,
                source_description=f"Velero Backup/{backup_name} creation request and response",
                acquisition_method="Kubernetes custom resource creation",
                source_stable=True,
                notes="Written before the wait so the request survives collector termination.",
            )
        )

        final = self._await_completion(backup_name, deadline, result)
        completed_monotonic = time.monotonic()

        consistency_window_ms = (completed_monotonic - request_monotonic) * 1000.0
        phase = ((final or {}).get("status") or {}).get("phase", "Unknown")

        write = self.store.write_json_artefact(package, self.layer, "velero_backup_result.json", {
            "backup_name": backup_name,
            "final_phase": phase,
            "final_object": final,
            "requested_at": requested_at,
            "observed_completion_at": utcnow_iso(),
            "consistency_window_ms": round(consistency_window_ms, 2),
            "consistency_note": (
                "The volume snapshot is not atomic with respect to the pod runtime state captured "
                "by this acquisition. The consistency window above is the interval between the "
                "snapshot being requested and its reported completion; writes to the volume during "
                "this interval may or may not be reflected in the snapshot. This is a property of "
                "asynchronous cloud snapshotting, not of the tool, and is reported so that it can "
                "be weighed rather than assumed away."
            ),
        })
        result.records.append(
            artefact_record_from_result(
                "velero_backup_result", self.layer, write,
                collector=self.name,
                source_description=f"Velero Backup/{backup_name} terminal status",
                acquisition_method="polled Kubernetes custom resource status until terminal phase or deadline",
                source_stable=phase in TERMINAL_PHASES,
                notes=f"Terminal phase: {phase}. Consistency window {consistency_window_ms:.0f} ms.",
            )
        )

        if phase == "Completed":
            pass
        elif phase in {"PartiallyFailed"}:
            result.gaps.append(
                f"Velero backup {backup_name} partially failed; some volumes may not be snapshotted"
            )
        elif phase in {"Failed", "FailedValidation"}:
            result.errors.append(f"Velero backup {backup_name} reported phase {phase}")
            result.gaps.append("persistent-volume snapshot failed; volume content not preserved")
        else:
            result.truncated = True
            result.gaps.append(
                f"Velero backup {backup_name} had not reached a terminal phase within the collector "
                f"deadline (last observed: {phase}); the backup may still complete and should be "
                "verified in Velero and bound into the case record manually"
            )

        return result

    # ---- helpers -------------------------------------------------------

    @staticmethod
    def _mounted_claims(pod: dict) -> list[dict]:
        claims: list[dict] = []
        for volume in (pod.get("spec") or {}).get("volumes") or []:
            pvc = volume.get("persistentVolumeClaim")
            if pvc and pvc.get("claimName"):
                claims.append(
                    {
                        "volume_name": volume.get("name"),
                        "claim_name": pvc["claimName"],
                        "read_only": pvc.get("readOnly", False),
                    }
                )
        return claims

    def _backup_manifest(self, name: str, target: CollectionTarget, claims: list[dict],
                         acquisition_id: str, event: "TriggerEvent") -> dict:
        """Construct the Backup CR.

        ``snapshotVolumes: true`` and ``defaultVolumesToFsBackup: false`` request
        a CSI/provider snapshot rather than a filesystem copy. A provider snapshot
        is closer to point-in-time; a filesystem copy walks the volume while it is
        being written and so has a wider and less well-defined consistency window.

        ``ttl`` is set from the configured retention period. Leaving the default
        would allow Velero to expire the backup — and with it the snapshot —
        before the retention period the case requires.
        """
        return {
            "apiVersion": f"{VELERO_GROUP}/{VELERO_VERSION}",
            "kind": "Backup",
            "metadata": {
                "name": name,
                "namespace": self.settings.collection.velero_namespace,
                "labels": {
                    "k8s-fact.io/acquisition-id": acquisition_id[:63],
                    "k8s-fact.io/case-reference": self.settings.case_reference[:63],
                    "k8s-fact.io/purpose": "forensic-preservation",
                },
                "annotations": {
                    "k8s-fact.io/trigger-rule": event.rule[:255],
                    "k8s-fact.io/trigger-reference": event.reference(),
                    "k8s-fact.io/trigger-event-time": event.event_time,
                    "k8s-fact.io/target-pod": target.key,
                    "k8s-fact.io/authority": self.settings.authority[:255],
                },
            },
            "spec": {
                "includedNamespaces": [target.namespace],
                "includedResources": ["persistentvolumeclaims", "persistentvolumes", "pods"],
                "labelSelector": None,
                "snapshotVolumes": True,
                "defaultVolumesToFsBackup": False,
                "ttl": f"{max(self.settings.store.retention_days, 1) * 24}h0m0s",
                "storageLocation": "default",
            },
        }

    def _await_completion(self, name: str, deadline: float, result: CollectorResult) -> dict | None:
        """Poll the Backup until terminal or deadline.

        Backoff starts at 1 s and grows to 5 s. A tight poll would add API server
        load during an incident, which is when the control plane is least able to
        absorb it.
        """
        path = (
            f"/apis/{VELERO_GROUP}/{VELERO_VERSION}/namespaces/"
            f"{self.settings.collection.velero_namespace}/{VELERO_BACKUPS}/{name}"
        )
        budget = min(self.settings.collection.velero_backup_timeout_seconds, self._remaining(deadline))
        end = time.monotonic() + budget
        interval = 1.0
        last: dict | None = None

        while time.monotonic() < end:
            try:
                last = self.kube.raw_get(path, timeout=8.0)
            except ApiException as exc:
                result.errors.append(f"backup status poll failed: HTTP {getattr(exc, 'status', '?')}")
                return last
            phase = ((last or {}).get("status") or {}).get("phase", "")
            if phase in TERMINAL_PHASES:
                return last
            time.sleep(min(interval, max(0.0, end - time.monotonic())))
            interval = min(interval * 1.5, 5.0)
        return last
