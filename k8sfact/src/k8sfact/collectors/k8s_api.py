"""
Control-plane evidence collectors: pod descriptor, cluster context, container logs.

These three collectors acquire everything obtainable from the Kubernetes API
server. Between them they answer the orchestration-layer questions that
container-level tooling cannot: what was this pod declared to be, who or what
created it, what authority did it hold, what did the control plane observe
happening to it, and what did the application itself record.
"""

from __future__ import annotations

import logging
import re
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING

from ..kube import ApiException, KubeClient, KubeUnavailable
from ..store import artefact_record_from_result
from .base import CollectionTarget, CollectorResult, EvidenceCollector

if TYPE_CHECKING:  # pragma: no cover
    from ..config import Settings
    from ..store import EvidenceStore
    from ..triggers import TriggerEvent

log = logging.getLogger(__name__)


class _KubeBackedCollector(EvidenceCollector):
    """Shared Kubernetes client handling."""

    def __init__(self, settings: "Settings", store: "EvidenceStore", kube: KubeClient | None = None) -> None:
        super().__init__(settings, store)
        self._kube = kube
        self._kube_error: str = ""
        if self._kube is None:
            try:
                self._kube = KubeClient()
            except KubeUnavailable as exc:
                self._kube_error = str(exc)

    def is_available(self) -> tuple[bool, str]:
        if self._kube is None:
            return False, f"Kubernetes API unavailable: {self._kube_error}"
        return True, ""

    @property
    def kube(self) -> KubeClient:
        assert self._kube is not None
        return self._kube


class PodDescriptorCollector(_KubeBackedCollector):
    """Acquire the pod object, its owner chain and its node.

    This collector runs early despite the pod descriptor being less volatile than
    process state, for a practical reason: later collectors need the pod object to
    enumerate containers and resolve the service account, so it is acquired first
    and cached on the target. The volatility ordering is preserved for the
    *artefacts that race destruction*; the descriptor is readable from the API
    server for as long as the object exists, and once the finalizer is in place
    the object cannot be removed.
    """

    layer = "pod_descriptor"
    description = "Pod specification, status, conditions, owner chain and host node object"
    default_timeout_seconds = 15.0

    def collect(self, *, package: Path, target: CollectionTarget, event: "TriggerEvent",
                acquisition_id: str, deadline: float) -> CollectorResult:
        result = self._result()

        pod = None
        try:
            pod = self.kube.get_pod(target.namespace, target.pod_name, timeout=min(10.0, self._remaining(deadline)))
        except ApiException as exc:
            result.errors.append(f"pod read failed: HTTP {getattr(exc, 'status', '?')}")

        if pod is None:
            # The pod is already gone. This is the precise failure condition the
            # project exists to characterise, so it is recorded as a structured
            # gap rather than a bare error: the absence is itself a finding and is
            # counted in the FSR-3 evaluation.
            result.gaps.append(
                "pod object not present at acquisition time: the pod was deleted before "
                "acquisition began, so no pod-scoped runtime evidence is recoverable"
            )
            write = self.store.write_json_artefact(
                package, self.layer, "pod_absent.json",
                {
                    "namespace": target.namespace,
                    "pod_name": target.pod_name,
                    "observation": "pod object returned HTTP 404 at acquisition time",
                    "trigger_reference": event.reference(),
                    "trigger_event_time": event.event_time,
                    "acquisition_id": acquisition_id,
                },
            )
            result.records.append(
                artefact_record_from_result(
                    "pod_absent", self.layer, write,
                    collector=self.name,
                    source_description=f"absence of pod {target.key} in the Kubernetes API",
                    acquisition_method="negative observation recorded as evidence",
                    source_stable=True,
                    notes="Recorded to distinguish 'nothing was captured' from 'nothing existed to capture'.",
                )
            )
            return result

        target.pod_object = pod
        if not target.node_name:
            target.node_name = (pod.get("spec") or {}).get("nodeName", "") or ""

        write = self.store.write_json_artefact(package, self.layer, "pod.json", pod)
        result.records.append(
            artefact_record_from_result(
                "pod", self.layer, write,
                collector=self.name,
                source_description=f"GET /api/v1/namespaces/{target.namespace}/pods/{target.pod_name}",
                acquisition_method="Kubernetes API read, response preserved as served",
                source_stable=False,
                notes="Pod status is live state; the object may change after acquisition.",
            )
        )

        # Owner chain.
        if not self._expired(deadline):
            try:
                chain = self.kube.owner_chain(target.namespace, pod, timeout=min(8.0, self._remaining(deadline)))
                write = self.store.write_json_artefact(package, self.layer, "owner_chain.json", chain)
                unresolved = [c for c in chain if not c.get("resolved")]
                if unresolved:
                    result.gaps.append(f"{len(unresolved)} owner reference(s) could not be resolved")
                result.records.append(
                    artefact_record_from_result(
                        "owner_chain", self.layer, write,
                        collector=self.name,
                        source_description="ownerReferences walked from pod to root controller",
                        acquisition_method="iterative Kubernetes API reads, depth-bounded",
                        source_stable=False,
                        notes="Establishes the declared intent against which the observed pod is compared.",
                    )
                )
            except ApiException as exc:
                result.errors.append(f"owner chain walk failed: HTTP {getattr(exc, 'status', '?')}")

        # Node object.
        if target.node_name and not self._expired(deadline):
            node = self.kube.get_node(target.node_name, timeout=min(8.0, self._remaining(deadline)))
            if node is None:
                result.gaps.append(f"node object '{target.node_name}' not readable (RBAC or already removed)")
            else:
                write = self.store.write_json_artefact(package, self.layer, "node.json", node)
                result.records.append(
                    artefact_record_from_result(
                        "node", self.layer, write,
                        collector=self.name,
                        source_description=f"GET /api/v1/nodes/{target.node_name}",
                        acquisition_method="Kubernetes API read",
                        source_stable=False,
                        notes="Identifies the host whose kernel-level artefacts correspond to this pod.",
                    )
                )

        # Server version: needed to interpret the artefacts later, since field
        # semantics change between Kubernetes versions.
        if not self._expired(deadline):
            try:
                version = self.kube.server_version(timeout=min(5.0, self._remaining(deadline)))
                write = self.store.write_json_artefact(package, self.layer, "server_version.json", version)
                result.records.append(
                    artefact_record_from_result(
                        "server_version", self.layer, write,
                        collector=self.name,
                        source_description="GET /version",
                        acquisition_method="Kubernetes API read",
                        source_stable=True,
                        notes="Recorded so artefact field semantics can be interpreted against the correct API version.",
                    )
                )
            except ApiException:
                result.gaps.append("server version not readable")

        return result


class ContainerLogCollector(_KubeBackedCollector):
    """Acquire stdout/stderr for every container, current and previous instance.

    Container logs are the most commonly available container evidence and the
    most commonly over-relied upon. They are application-controlled: an attacker
    with code execution in the container can write arbitrary content to them, and
    a container that is restarted loses its current log to the previous-instance
    slot where many collection scripts never look. Both the current and previous
    instance are therefore acquired, and the manifest records that the source is
    application-controlled so that a reviewer weighs it accordingly.
    """

    layer = "container_logs"
    description = "Container stdout/stderr for current and previous instances, with RFC 3339 timestamps"
    default_timeout_seconds = 30.0

    def collect(self, *, package: Path, target: CollectionTarget, event: "TriggerEvent",
                acquisition_id: str, deadline: float) -> CollectorResult:
        result = self._result()
        pod = target.pod_object
        if pod is None:
            try:
                pod = self.kube.get_pod(target.namespace, target.pod_name, timeout=min(8.0, self._remaining(deadline)))
            except ApiException:
                pod = None
        if pod is None:
            result.gaps.append("pod not available; container logs not acquirable")
            return result

        spec = pod.get("spec") or {}
        containers = [c.get("name", "") for c in (spec.get("containers") or []) if c.get("name")]
        containers += [c.get("name", "") for c in (spec.get("initContainers") or []) if c.get("name")]
        containers += [c.get("name", "") for c in (spec.get("ephemeralContainers") or []) if c.get("name")]

        if not containers:
            result.gaps.append("pod declares no containers")
            return result

        policy = self.settings.collection
        for container in containers:
            for previous in (False, True):
                if self._expired(deadline):
                    result.truncated = True
                    result.gaps.append("deadline reached; remaining container logs not acquired")
                    return result

                label = "previous" if previous else "current"
                try:
                    text = self.kube.container_log(
                        target.namespace, target.pod_name, container,
                        previous=previous,
                        tail_lines=policy.log_tail_lines,
                        limit_bytes=policy.log_max_bytes,
                        timeout=min(12.0, self._remaining(deadline)),
                    )
                except ApiException as exc:
                    status = getattr(exc, "status", 0)
                    if previous and status in (400, 404):
                        # No previous instance exists. Expected for a container
                        # that has not restarted; not a gap.
                        continue
                    result.errors.append(f"log read failed for {container}/{label}: HTTP {status}")
                    continue

                if not text:
                    continue

                data = text.encode("utf-8", errors="replace")
                truncated = len(data) >= policy.log_max_bytes
                if truncated:
                    result.truncated = True

                source = BytesIO(data)
                write = self.store.copy_stream_artefact(
                    package, self.layer, f"{container}.{label}.log", source
                )
                result.records.append(
                    artefact_record_from_result(
                        f"{container}.{label}", self.layer, write,
                        collector=self.name,
                        source_description=(
                            f"GET pods/{target.pod_name}/log?container={container}"
                            f"{'&previous=true' if previous else ''}"
                        ),
                        acquisition_method=(
                            f"kubelet log read via API server, tailLines={policy.log_tail_lines}, "
                            f"limitBytes={policy.log_max_bytes}"
                        ),
                        source_stable=previous,  # previous-instance logs are closed and stable
                        notes=(
                            "Application-controlled output; content is attributable to the workload, "
                            "not to the platform, and may have been influenced by an attacker with "
                            "code execution in the container."
                            + (" Truncated at the configured byte limit." if truncated else "")
                        ),
                    )
                )

        if not result.records:
            result.gaps.append("no container log content available at acquisition time")
        return result


class ClusterContextCollector(_KubeBackedCollector):
    """Acquire the surrounding cluster state: events, identity, authority, network policy.

    This collector produces the artefacts that let an investigator answer the
    blast-radius question. A compromised pod's significance depends almost
    entirely on what it was permitted to reach, and that information lives in
    objects other than the pod.
    """

    layer = "cluster_context"
    description = "Pod events, service account, effective RBAC bindings, network policies"
    default_timeout_seconds = 25.0

    def collect(self, *, package: Path, target: CollectionTarget, event: "TriggerEvent",
                acquisition_id: str, deadline: float) -> CollectorResult:
        result = self._result()

        # Events.
        try:
            events = self.kube.list_pod_events(
                target.namespace, target.pod_name, timeout=min(10.0, self._remaining(deadline))
            )
            write = self.store.write_json_artefact(package, self.layer, "pod_events.json", events)
            result.records.append(
                artefact_record_from_result(
                    "pod_events", self.layer, write,
                    collector=self.name,
                    source_description=f"GET events?fieldSelector=involvedObject.name={target.pod_name}",
                    acquisition_method="Kubernetes API read with server-side field selector",
                    source_stable=False,
                    notes=(
                        "Kubernetes Events are retained for one hour by default; events older than "
                        "the retention window are unrecoverable from the API and must be sourced "
                        "from the audit log instead."
                    ),
                )
            )
        except ApiException as exc:
            result.errors.append(f"event read failed: HTTP {getattr(exc, 'status', '?')}")

        pod = target.pod_object
        sa_name = ""
        if pod:
            spec = pod.get("spec") or {}
            sa_name = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"

        # Service account and its authority.
        if sa_name and not self._expired(deadline):
            sa = self.kube.service_account(target.namespace, sa_name, timeout=min(6.0, self._remaining(deadline)))
            if sa is None:
                result.gaps.append(f"service account '{sa_name}' not readable")
            else:
                write = self.store.write_json_artefact(package, self.layer, "service_account.json", sa)
                result.records.append(
                    artefact_record_from_result(
                        "service_account", self.layer, write,
                        collector=self.name,
                        source_description=f"GET serviceaccounts/{sa_name}",
                        acquisition_method="Kubernetes API read",
                        source_stable=False,
                        notes="The identity under which the workload authenticated to the API server.",
                    )
                )

            if not self._expired(deadline):
                bindings = self.kube.role_bindings_for_subject(
                    target.namespace, sa_name, timeout=min(12.0, self._remaining(deadline))
                )
                errors = [b for b in bindings if b.get("error")]
                if errors:
                    result.gaps.append(
                        f"{len(errors)} RBAC scope(s) not enumerable with the collector's own permissions"
                    )
                write = self.store.write_json_artefact(package, self.layer, "rbac_bindings.json", bindings)
                result.records.append(
                    artefact_record_from_result(
                        "rbac_bindings", self.layer, write,
                        collector=self.name,
                        source_description=f"RoleBindings and ClusterRoleBindings naming ServiceAccount {sa_name}",
                        acquisition_method="Kubernetes API list with client-side subject match",
                        source_stable=False,
                        notes=(
                            "Establishes the effective authority of the workload and therefore the "
                            "upper bound on what a successful compromise could reach."
                        ),
                    )
                )

        # Network policy: determines reachable peers.
        if not self._expired(deadline):
            try:
                policies = self.kube.network_policies(
                    target.namespace, timeout=min(8.0, self._remaining(deadline))
                )
                write = self.store.write_json_artefact(package, self.layer, "network_policies.json", policies)
                count = len(policies.get("items", []))
                if count == 0:
                    result.gaps.append(
                        "no NetworkPolicy objects in namespace: pod-to-pod traffic was unrestricted, "
                        "so lateral movement cannot be excluded on network-policy grounds"
                    )
                result.records.append(
                    artefact_record_from_result(
                        "network_policies", self.layer, write,
                        collector=self.name,
                        source_description=f"GET networkpolicies in namespace {target.namespace}",
                        acquisition_method="Kubernetes API read",
                        source_stable=False,
                        notes="Constrains the set of peers the workload could have reached.",
                    )
                )
            except ApiException as exc:
                result.errors.append(f"network policy read failed: HTTP {getattr(exc, 'status', '?')}")

        # Secret and ConfigMap references — names and value digests only.
        if pod and not self._expired(deadline):
            inventory = self._secret_inventory(pod)
            write = self.store.write_json_artefact(package, self.layer, "mounted_config_inventory.json", inventory)
            result.records.append(
                artefact_record_from_result(
                    "mounted_config_inventory", self.layer, write,
                    collector=self.name,
                    source_description="Secret and ConfigMap references declared in the pod spec",
                    acquisition_method="static analysis of the pod specification; no secret values read",
                    source_stable=False,
                    notes=(
                        "Secret values are deliberately NOT acquired. The inventory records which "
                        "credentials were reachable from the compromised workload, which is what an "
                        "investigator needs in order to scope rotation, without the evidence package "
                        "itself becoming a credential store."
                    ),
                )
            )

        return result

    @staticmethod
    def _secret_inventory(pod: dict) -> dict:
        """Enumerate credential and configuration references without reading values."""
        spec = pod.get("spec") or {}
        secrets: list[dict] = []
        configmaps: list[dict] = []

        for volume in spec.get("volumes") or []:
            if "secret" in volume and volume["secret"]:
                secrets.append(
                    {"via": "volume", "volume": volume.get("name"), "secret_name": volume["secret"].get("secretName")}
                )
            if "configMap" in volume and volume["configMap"]:
                configmaps.append(
                    {"via": "volume", "volume": volume.get("name"), "configmap_name": volume["configMap"].get("name")}
                )
            if "projected" in volume and volume["projected"]:
                for src in volume["projected"].get("sources") or []:
                    if src.get("secret"):
                        secrets.append({"via": "projected-volume", "volume": volume.get("name"),
                                        "secret_name": src["secret"].get("name")})
                    if src.get("serviceAccountToken"):
                        secrets.append({"via": "projected-sa-token", "volume": volume.get("name"),
                                        "audience": src["serviceAccountToken"].get("audience", "api")})

        all_containers = (spec.get("containers") or []) + (spec.get("initContainers") or [])
        for container in all_containers:
            for env in container.get("env") or []:
                ref = (env.get("valueFrom") or {})
                if ref.get("secretKeyRef"):
                    secrets.append({"via": "env", "container": container.get("name"),
                                    "variable": env.get("name"),
                                    "secret_name": ref["secretKeyRef"].get("name"),
                                    "secret_key": ref["secretKeyRef"].get("key")})
                if ref.get("configMapKeyRef"):
                    configmaps.append({"via": "env", "container": container.get("name"),
                                       "variable": env.get("name"),
                                       "configmap_name": ref["configMapKeyRef"].get("name")})
            for src in container.get("envFrom") or []:
                if src.get("secretRef"):
                    secrets.append({"via": "envFrom", "container": container.get("name"),
                                    "secret_name": src["secretRef"].get("name")})
                if src.get("configMapRef"):
                    configmaps.append({"via": "envFrom", "container": container.get("name"),
                                       "configmap_name": src["configMapRef"].get("name")})

        return {
            "secret_references": secrets,
            "configmap_references": configmaps,
            "automount_service_account_token": spec.get("automountServiceAccountToken", True),
            "service_account": spec.get("serviceAccountName") or spec.get("serviceAccount") or "default",
            "note": "Names and reference paths only. No secret values were read or stored.",
        }
