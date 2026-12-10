"""
Runtime-layer collector: the most volatile evidence, and the hardest to get.

This collector targets the evidence that is destroyed when a pod terminates:
process state, open network connections, the container's writable layer, and
process memory. It is the layer that the orchestration-level tools surveyed in
Chapter 4 do not reach, and it is the layer where fileless and memory-resident
activity lives — the category of attack that Stoyanov et al. (2026) identify as
leaving no trace once a container ends.

Three acquisition routes are implemented, tried in order of evidential strength.
Each has a different intrusiveness and availability profile, and the route
actually used is recorded in the manifest so that a reviewer knows which one
produced the artefact.

**Route 1 — kubelet container checkpoint (strongest).** Kubernetes exposes a
checkpoint endpoint on the kubelet which drives CRIU to write a full
checkpoint archive of the container, including process memory, to the node. This
is the only route that captures memory-resident evidence. It is a kubelet API
and requires the ``ContainerCheckpoint`` feature gate; it is alpha in 1.25 and
has moved to beta in later releases, so availability varies and on a managed
service such as AKS it may not be enabled at all. Where it is unavailable the
collector says so explicitly rather than silently degrading.

**Route 2 — node-level /proc acquisition via the companion DaemonSet.** A
privileged companion pod on the same node reads ``/proc`` for the processes in
the container's PID namespace. This captures the process table, command lines,
open file descriptors and socket inodes without requiring any binary to exist
inside the target container, which matters because a distroless or scratch image
contains no ``ps`` and no shell. It requires privileged host access, which many
clusters will not grant.

**Route 3 — in-container exec (weakest, and perturbing).** Executing a command
inside the target container. This is listed last and disabled by default because
it is the only route that perturbs the subject: it creates a process in the
container's namespaces, which appears in the very process table being acquired,
and it depends on binaries that may not exist or may have been replaced by the
attacker. Where it is used, the manifest records the perturbation explicitly, in
keeping with McKemmish's requirement that a forensically sound process identify
and account for the errors it introduces.
"""

from __future__ import annotations

import json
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

# Patterns whose matching environment variable values are replaced before the
# environment is written to evidence. The variable *name* is always preserved:
# knowing that a pod held DATABASE_PASSWORD is evidence; knowing its value turns
# the evidence package into a credential leak.
DEFAULT_REDACTIONS = (
    r"(?i)pass(word|wd)?", r"(?i)secret", r"(?i)token", r"(?i)api[_-]?key",
    r"(?i)private[_-]?key", r"(?i)credential", r"(?i)connection[_-]?string",
)


class PodRuntimeCollector(EvidenceCollector):
    """Acquire volatile runtime state for the target pod."""

    layer = "pod_runtime"
    description = (
        "Container runtime state: checkpoint archive where available, otherwise "
        "node-level process and socket inventory"
    )
    # Deliberately the shortest default deadline of any collector. This runs
    # first, inside the termination grace period, and every second it spends is a
    # second the remaining collectors do not have.
    default_timeout_seconds = 25.0

    def __init__(self, settings: "Settings", store: "EvidenceStore", kube: KubeClient | None = None) -> None:
        super().__init__(settings, store)
        self._kube = kube
        self._kube_error = ""
        if self._kube is None:
            try:
                self._kube = KubeClient()
            except KubeUnavailable as exc:
                self._kube_error = str(exc)
        self._redactions = [re.compile(p) for p in (settings.collection.redact_env_patterns or DEFAULT_REDACTIONS)]

    def is_available(self) -> tuple[bool, str]:
        if self._kube is None:
            return False, f"Kubernetes API unavailable: {self._kube_error}"
        return True, ""

    @property
    def kube(self) -> KubeClient:
        assert self._kube is not None
        return self._kube

    def collect(self, *, package: Path, target: CollectionTarget, event: "TriggerEvent",
                acquisition_id: str, deadline: float) -> CollectorResult:
        result = self._result()
        pod = target.pod_object
        if pod is None:
            try:
                pod = self.kube.get_pod(target.namespace, target.pod_name, timeout=min(6.0, self._remaining(deadline)))
                target.pod_object = pod
            except ApiException:
                pod = None

        if pod is None:
            result.gaps.append(
                "pod already destroyed: volatile runtime state is unrecoverable. "
                "This is the evidence-loss condition characterised in the project."
            )
            return result

        # 1. Container runtime status, always available and always recorded. This
        #    is cheap and gives restart counts, exit codes, termination reasons
        #    and the container IDs needed by the other routes.
        status = self._runtime_status(pod)
        write = self.store.write_json_artefact(package, self.layer, "container_runtime_status.json", status)
        result.records.append(
            artefact_record_from_result(
                "container_runtime_status", self.layer, write,
                collector=self.name,
                source_description="pod .status.containerStatuses as served by the API server",
                acquisition_method="derived from the acquired pod object; no additional system interaction",
                source_stable=False,
                notes=(
                    "Includes restart counts and last-termination state. A non-zero restart count "
                    "means earlier runtime state has already been destroyed and only the "
                    "previous-instance log remains of it."
                ),
            )
        )

        # 2. Redacted process environment, from the pod spec rather than from
        #    /proc. Declared environment is not the same as the live environment —
        #    an attacker can alter a running process's environment — so this is
        #    labelled as the *declared* environment to avoid overstating it.
        env = self._declared_environment(pod)
        write = self.store.write_json_artefact(package, self.layer, "declared_environment.json", env)
        result.records.append(
            artefact_record_from_result(
                "declared_environment", self.layer, write,
                collector=self.name,
                source_description="environment variables declared in the pod specification",
                acquisition_method="static read of the pod spec with pattern-based value redaction",
                source_stable=False,
                notes=(
                    "This is the DECLARED environment, not the live process environment. "
                    "Values matching the configured sensitive-name patterns are redacted; "
                    "variable names are preserved."
                ),
            )
        )

        # 3. Strongest available volatile route.
        checkpoint_done = False
        if not self._expired(deadline):
            checkpoint_done = self._try_checkpoint(package, target, result, deadline)

        if not checkpoint_done and self.settings.collection.enable_node_collector and not self._expired(deadline):
            self._try_node_collector(package, target, result, deadline)

        if not checkpoint_done and not self.settings.collection.enable_node_collector:
            result.gaps.append(
                "process memory not acquired: the kubelet checkpoint API is unavailable and the "
                "privileged node collector is disabled by configuration. Memory-resident and "
                "fileless activity in this container is therefore outside the acquired evidence."
            )

        return result

    # ---- route 1: kubelet checkpoint -----------------------------------

    def _try_checkpoint(self, package: Path, target: CollectionTarget,
                        result: CollectorResult, deadline: float) -> bool:
        """Request a CRIU checkpoint of each container via the kubelet.

        The endpoint is ``POST /checkpoint/{namespace}/{pod}/{container}`` on the
        kubelet. The archive is written to the node's checkpoint directory, not
        returned in the response, so what is recorded here is the *location and
        attestation* of the checkpoint rather than its bytes. Retrieving the
        archive itself requires node filesystem access, which is the companion
        DaemonSet's job; where the companion is disabled the checkpoint still
        exists on the node and the manifest records where to find it, which
        preserves the investigative lead even though the artefact is not in the
        package.
        """
        pod = target.pod_object or {}
        containers = [c.get("name", "") for c in ((pod.get("spec") or {}).get("containers") or []) if c.get("name")]
        if not containers:
            return False

        node = target.node_name
        if not node:
            result.gaps.append("node name unknown; checkpoint route unavailable")
            return False

        attempted: list[dict] = []
        any_success = False

        for container in containers:
            if self._expired(deadline):
                result.truncated = True
                break
            path = f"/api/v1/nodes/{node}/proxy/checkpoint/{target.namespace}/{target.pod_name}/{container}"
            record: dict = {"container": container, "endpoint": path}
            try:
                response = self.kube.api.call_api(
                    path, "POST",
                    auth_settings=["BearerToken"],
                    response_type="object",
                    _preload_content=False,
                    _request_timeout=min(15.0, self._remaining(deadline)),
                )
                body = response[0].data if isinstance(response, tuple) else response.data
                payload = json.loads(body.decode("utf-8")) if isinstance(body, bytes) else {}
                record.update({"outcome": "success", "response": payload})
                any_success = True
            except ApiException as exc:
                status = getattr(exc, "status", 0)
                record.update({"outcome": "failed", "http_status": status, "body": str(getattr(exc, "body", ""))[:600]})
                if status == 404:
                    record["interpretation"] = (
                        "kubelet checkpoint endpoint not present: the ContainerCheckpoint feature "
                        "gate is disabled or the Kubernetes version predates it"
                    )
                elif status in (401, 403):
                    record["interpretation"] = (
                        "checkpoint refused: the collector's service account lacks "
                        "nodes/proxy permission, which is withheld by default"
                    )
                elif status == 500:
                    record["interpretation"] = (
                        "kubelet accepted the request but CRIU checkpointing failed; commonly "
                        "because the container runtime was not built with CRIU support"
                    )
            except Exception as exc:  # noqa: BLE001
                record.update({"outcome": "error", "error": f"{type(exc).__name__}: {exc}"})
            attempted.append(record)

        write = self.store.write_json_artefact(package, self.layer, "checkpoint_attempts.json", {
            "node": node,
            "attempts": attempted,
            "note": (
                "Checkpoint archives are written to the node's checkpoint directory "
                "(typically /var/lib/kubelet/checkpoints) and are not returned in the API "
                "response. Where an attempt succeeded, the archive must be retrieved from the "
                "node to be included in an evidence package."
            ),
        })
        result.records.append(
            artefact_record_from_result(
                "checkpoint_attempts", self.layer, write,
                collector=self.name,
                source_description=f"kubelet checkpoint API on node {node}",
                acquisition_method="POST to kubelet checkpoint endpoint via API server node proxy",
                source_stable=True,
                notes=(
                    "Records the outcome of every checkpoint attempt including failures and the "
                    "reason for each, so that the absence of a memory artefact is explained "
                    "rather than unexplained."
                ),
            )
        )

        if not any_success:
            result.gaps.append(
                "kubelet checkpoint unavailable on this cluster; see checkpoint_attempts.json "
                "for the per-container reason"
            )
        return any_success

    # ---- route 2: node companion ---------------------------------------

    def _try_node_collector(self, package: Path, target: CollectionTarget,
                            result: CollectorResult, deadline: float) -> None:
        """Request a /proc inventory from the privileged companion on the node.

        The companion exposes a small HTTP API on the node and is addressed
        through the API server's pod proxy, so no additional network exposure is
        required. Where the companion is not deployed, this records the absence.
        """
        node = target.node_name
        if not node:
            result.gaps.append("node name unknown; node collector unavailable")
            return

        path = (
            f"/api/v1/namespaces/k8s-fact/services/k8s-fact-node-agent:9900/proxy"
            f"/inventory?namespace={target.namespace}&pod={target.pod_name}"
        )
        try:
            response = self.kube.api.call_api(
                path, "GET",
                auth_settings=["BearerToken"],
                response_type="object",
                _preload_content=False,
                _request_timeout=min(15.0, self._remaining(deadline)),
            )
            body = response[0].data if isinstance(response, tuple) else response.data
            payload = json.loads(body.decode("utf-8")) if isinstance(body, bytes) else {}
        except Exception as exc:  # noqa: BLE001
            result.gaps.append(
                f"node-level process inventory unavailable: {type(exc).__name__}. "
                "Process table, open sockets and file descriptors are therefore outside "
                "the acquired evidence."
            )
            return

        write = self.store.write_json_artefact(package, self.layer, "node_process_inventory.json", payload)
        result.records.append(
            artefact_record_from_result(
                "node_process_inventory", self.layer, write,
                collector=self.name,
                source_description=f"/proc inventory for the pod's PID namespace on node {node}",
                acquisition_method="read-only /proc traversal by the privileged companion DaemonSet",
                source_stable=False,
                notes=(
                    "Acquired from the node rather than from inside the container, so it does not "
                    "depend on binaries existing in the container image and is not subject to "
                    "substitution of in-container tooling by an attacker. The read is not atomic: "
                    "processes may start or exit during traversal, so the inventory is a sample "
                    "over the traversal window rather than an instantaneous snapshot."
                ),
            )
        )

    # ---- derivations ---------------------------------------------------

    @staticmethod
    def _runtime_status(pod: dict) -> dict:
        status = pod.get("status") or {}
        out: dict = {
            "phase": status.get("phase"),
            "pod_ip": status.get("podIP"),
            "host_ip": status.get("hostIP"),
            "start_time": status.get("startTime"),
            "qos_class": status.get("qosClass"),
            "deletion_timestamp": (pod.get("metadata") or {}).get("deletionTimestamp"),
            "deletion_grace_period_seconds": (pod.get("metadata") or {}).get("deletionGracePeriodSeconds"),
            "conditions": status.get("conditions") or [],
            "containers": [],
        }
        for group in ("containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses"):
            for cs in status.get(group) or []:
                out["containers"].append(
                    {
                        "group": group,
                        "name": cs.get("name"),
                        "container_id": cs.get("containerID"),
                        "image": cs.get("image"),
                        "image_id": cs.get("imageID"),
                        "ready": cs.get("ready"),
                        "started": cs.get("started"),
                        "restart_count": cs.get("restartCount"),
                        "state": cs.get("state"),
                        "last_state": cs.get("lastState"),
                    }
                )
        return out

    def _declared_environment(self, pod: dict) -> dict:
        spec = pod.get("spec") or {}
        containers: list[dict] = []
        for group in ("containers", "initContainers"):
            for container in spec.get(group) or []:
                entries: list[dict] = []
                for env in container.get("env") or []:
                    name = env.get("name", "")
                    entry: dict = {"name": name}
                    if "value" in env:
                        entry["value"] = self._redact(name, env.get("value", ""))
                    if env.get("valueFrom"):
                        # Reference only; the referenced value is not resolved.
                        entry["value_from"] = env["valueFrom"]
                        entry["value"] = "<not resolved: sourced from a reference>"
                    entries.append(entry)
                containers.append(
                    {
                        "group": group,
                        "name": container.get("name"),
                        "image": container.get("image"),
                        "command": container.get("command"),
                        "args": container.get("args"),
                        "working_dir": container.get("workingDir"),
                        "security_context": container.get("securityContext"),
                        "env": entries,
                        "env_from": container.get("envFrom"),
                        "volume_mounts": container.get("volumeMounts"),
                    }
                )
        return {
            "pod_security_context": spec.get("securityContext"),
            "host_network": spec.get("hostNetwork", False),
            "host_pid": spec.get("hostPID", False),
            "host_ipc": spec.get("hostIPC", False),
            "node_name": spec.get("nodeName"),
            "containers": containers,
            "redaction_note": (
                "Values of variables whose names match the configured sensitive-name patterns "
                "have been replaced. Names are preserved. Values sourced from Secret or ConfigMap "
                "references were not resolved."
            ),
        }

    def _redact(self, name: str, value: str) -> str:
        for pattern in self._redactions:
            if pattern.search(name):
                return f"<redacted: {len(value)} bytes, sha256:{__import__('hashlib').sha256(value.encode()).hexdigest()[:16]}>"
        return value
