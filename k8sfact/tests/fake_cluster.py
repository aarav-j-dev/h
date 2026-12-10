"""
An in-memory fake of the Kubernetes API, for deterministic end-to-end testing.

The acquisition path cannot be exercised reliably against a real cluster in a
test suite: pod deletion is asynchronous, Falco detections are probabilistic, and
the timing of a grace period is not under the test's control. A fake lets each
behaviour be provoked exactly — including the behaviours that matter most and are
hardest to reproduce on demand, such as a pod disappearing *during* acquisition.

This is a test double, not a simulator. It implements only the API surface
``KubeClient`` uses, and it is honest about that: a test passing here establishes
that the orchestration logic is correct, not that it works against a real API
server. The latter is established by the Minikube and AKS runs in Chapter 6.
"""

from __future__ import annotations

import json
from typing import Any, Callable


class FakeApiException(Exception):
    """Mirrors kubernetes.client.rest.ApiException."""

    def __init__(self, status: int, reason: str = "", body: str = "") -> None:
        super().__init__(f"HTTP {status}: {reason}")
        self.status = status
        self.reason = reason
        self.body = body


class FakeResponse:
    def __init__(self, payload: Any) -> None:
        self.data = json.dumps(payload).encode("utf-8")


class FakeApiClient:
    def __init__(self, cluster: "FakeCluster") -> None:
        self.cluster = cluster

    def call_api(self, path: str, method: str = "GET", **kwargs: Any) -> tuple:
        return (self.cluster.handle(path, method, **kwargs), 200, {})

    def sanitize_for_serialization(self, obj: Any) -> Any:
        return obj

    def close(self) -> None:
        pass


class FakeCluster:
    """A minimal, controllable Kubernetes API."""

    def __init__(self) -> None:
        self.pods: dict[str, dict] = {}
        self.nodes: dict[str, dict] = {}
        self.service_accounts: dict[str, dict] = {}
        self.events: dict[str, list[dict]] = {}
        self.logs: dict[tuple[str, str, bool], str] = {}
        self.role_bindings: list[dict] = []
        self.cluster_role_bindings: list[dict] = []
        self.network_policies: dict[str, list[dict]] = {}
        self.velero_backups: dict[str, dict] = {}
        self.velero_installed = False
        self.checkpoint_supported = False
        self.deployments: dict[str, dict] = {}
        self.replica_sets: dict[str, dict] = {}

        #: Request log, so tests can assert on what the tool actually did —
        #: including that it did NOT write anything other than finalizers.
        self.calls: list[tuple[str, str]] = []
        #: Hooks keyed by path fragment, letting a test inject a failure or a
        #: race at an exact point in the acquisition.
        self.hooks: dict[str, Callable[[str, str], Any]] = {}
        self.server_version = {"major": "1", "minor": "29", "gitVersion": "v1.29.4"}

    # ---- fixture construction ------------------------------------------

    def add_pod(
        self,
        namespace: str,
        name: str,
        *,
        containers: list[str] | None = None,
        node: str = "node-1",
        service_account: str = "default",
        pvcs: list[str] | None = None,
        grace_period: int = 30,
        deletion_timestamp: str | None = None,
        finalizers: list[str] | None = None,
        restart_count: int = 0,
        env: dict[str, str] | None = None,
        privileged: bool = False,
        labels: dict[str, str] | None = None,
    ) -> dict:
        container_names = containers or ["app"]
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": namespace,
                "uid": f"uid-{namespace}-{name}",
                "labels": labels or {"app": name},
                "finalizers": list(finalizers or []),
                "creationTimestamp": "2026-12-08T11:00:00Z",
                "ownerReferences": [
                    {"apiVersion": "apps/v1", "kind": "ReplicaSet",
                     "name": f"{name}-rs", "controller": True, "uid": f"uid-rs-{name}"}
                ],
            },
            "spec": {
                "nodeName": node,
                "serviceAccountName": service_account,
                "terminationGracePeriodSeconds": grace_period,
                "hostNetwork": False,
                "hostPID": False,
                "containers": [
                    {
                        "name": c,
                        "image": f"registry.example.test/{c}:1.0.0",
                        "command": ["/usr/bin/app"],
                        "env": [{"name": k, "value": v} for k, v in (env or {}).items()],
                        "securityContext": {"privileged": privileged,
                                            "allowPrivilegeEscalation": privileged},
                        "volumeMounts": [{"name": f"data-{i}", "mountPath": f"/data/{i}"}
                                         for i, _ in enumerate(pvcs or [])],
                    }
                    for c in container_names
                ],
                "volumes": [
                    {"name": f"data-{i}", "persistentVolumeClaim": {"claimName": claim}}
                    for i, claim in enumerate(pvcs or [])
                ],
            },
            "status": {
                "phase": "Running",
                "podIP": "10.244.1.17",
                "hostIP": "10.0.0.4",
                "startTime": "2026-12-08T11:00:05Z",
                "qosClass": "Burstable",
                "conditions": [{"type": "Ready", "status": "True"}],
                "containerStatuses": [
                    {
                        "name": c,
                        "containerID": f"containerd://{abs(hash(c)) % (10 ** 12):012d}",
                        "image": f"registry.example.test/{c}:1.0.0",
                        "imageID": f"sha256:{abs(hash(c)) % (10 ** 16):016x}",
                        "ready": True,
                        "started": True,
                        "restartCount": restart_count,
                        "state": {"running": {"startedAt": "2026-12-08T11:00:05Z"}},
                        "lastState": (
                            {"terminated": {"exitCode": 137, "reason": "OOMKilled",
                                            "finishedAt": "2026-12-08T10:59:00Z"}}
                            if restart_count else {}
                        ),
                    }
                    for c in container_names
                ],
            },
        }
        if deletion_timestamp:
            pod["metadata"]["deletionTimestamp"] = deletion_timestamp
            pod["metadata"]["deletionGracePeriodSeconds"] = grace_period

        self.pods[f"{namespace}/{name}"] = pod
        self.replica_sets[f"{namespace}/{name}-rs"] = {
            "apiVersion": "apps/v1", "kind": "ReplicaSet",
            "metadata": {
                "name": f"{name}-rs", "namespace": namespace,
                "ownerReferences": [{"apiVersion": "apps/v1", "kind": "Deployment",
                                     "name": name, "controller": True}],
            },
            "spec": {"replicas": 3},
        }
        self.deployments[f"{namespace}/{name}"] = {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": name, "namespace": namespace},
            "spec": {"replicas": 3},
        }
        self.nodes.setdefault(node, {
            "apiVersion": "v1", "kind": "Node",
            "metadata": {"name": node, "labels": {"kubernetes.io/os": "linux"}},
            "status": {"nodeInfo": {"kernelVersion": "5.15.0-1057-azure",
                                    "containerRuntimeVersion": "containerd://1.7.15",
                                    "osImage": "Ubuntu 22.04.4 LTS"}},
        })
        self.service_accounts.setdefault(f"{namespace}/{service_account}", {
            "apiVersion": "v1", "kind": "ServiceAccount",
            "metadata": {"name": service_account, "namespace": namespace},
        })
        self.events.setdefault(f"{namespace}/{name}", [
            {"reason": "Scheduled", "message": f"Successfully assigned {namespace}/{name} to {node}",
             "firstTimestamp": "2026-12-08T11:00:00Z", "type": "Normal",
             "involvedObject": {"name": name, "namespace": namespace, "kind": "Pod"}},
            {"reason": "Pulled", "message": "Container image already present on machine",
             "firstTimestamp": "2026-12-08T11:00:03Z", "type": "Normal",
             "involvedObject": {"name": name, "namespace": namespace, "kind": "Pod"}},
        ])
        self.network_policies.setdefault(namespace, [])
        for container in container_names:
            self.logs.setdefault(
                (f"{namespace}/{name}", container, False),
                "2026-12-08T11:00:06.000000000Z starting up\n"
                "2026-12-08T11:30:00.000000000Z GET /healthz 200\n",
            )
            if restart_count:
                self.logs.setdefault(
                    (f"{namespace}/{name}", container, True),
                    "2026-12-08T10:58:00.000000000Z previous instance log\n"
                    "2026-12-08T10:58:59.000000000Z fatal: out of memory\n",
                )
        return pod

    def grant_cluster_admin(self, namespace: str, service_account: str) -> None:
        self.cluster_role_bindings.append({
            "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
            "metadata": {"name": f"{service_account}-cluster-admin"},
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [{"kind": "ServiceAccount", "name": service_account, "namespace": namespace}],
        })

    def install_velero(self) -> None:
        self.velero_installed = True

    def delete_pod_abruptly(self, namespace: str, name: str) -> None:
        """Remove the pod with no grace period, as if it had already gone."""
        self.pods.pop(f"{namespace}/{name}", None)

    # ---- request handling ----------------------------------------------

    def handle(self, path: str, method: str, **kwargs: Any) -> FakeResponse:
        self.calls.append((method, path))

        # Iterate over a snapshot: a hook may register or remove another hook,
        # which is how a test injects a one-shot event such as a deletion landing
        # mid-acquisition.
        for fragment, hook in list(self.hooks.items()):
            if fragment in path:
                outcome = hook(path, method)
                if isinstance(outcome, Exception):
                    raise outcome
                if outcome is not None:
                    return FakeResponse(outcome)

        if path == "/version":
            return FakeResponse(self.server_version)

        if "/checkpoint/" in path and method == "POST":
            if not self.checkpoint_supported:
                raise FakeApiException(404, "not found", "the server could not find the requested resource")
            return FakeResponse({"items": ["/var/lib/kubelet/checkpoints/checkpoint-fake.tar"]})

        if "/k8s-fact-node-agent" in path:
            raise FakeApiException(503, "service unavailable", "node agent not deployed")

        if "velero.io" in path:
            return self._handle_velero(path, method, kwargs)

        if "/pods/" in path and "/log" in path:
            return self._handle_log(path, kwargs)

        if "/pods/" in path:
            return self._handle_pod(path, method, kwargs)

        if path == "/api/v1/pods" or (path.endswith("/pods") and method == "GET"):
            return FakeResponse({"items": list(self.pods.values())})

        if "/events" in path:
            return self._handle_events(path, kwargs)

        if "/serviceaccounts/" in path:
            key = self._key_from(path, "serviceaccounts")
            account = self.service_accounts.get(key)
            if account is None:
                raise FakeApiException(404, "not found")
            return FakeResponse(account)

        if "/rolebindings" in path:
            return FakeResponse({"items": self.role_bindings})

        if "/clusterrolebindings" in path:
            return FakeResponse({"items": self.cluster_role_bindings})

        if "/networkpolicies" in path:
            namespace = self._namespace_from(path)
            return FakeResponse({"items": self.network_policies.get(namespace, [])})

        if "/nodes/" in path:
            name = path.rsplit("/", 1)[-1]
            node = self.nodes.get(name)
            if node is None:
                raise FakeApiException(404, "not found")
            return FakeResponse(node)

        if "/replicasets/" in path:
            key = self._key_from(path, "replicasets")
            obj = self.replica_sets.get(key)
            if obj is None:
                raise FakeApiException(404, "not found")
            return FakeResponse(obj)

        if "/deployments/" in path:
            key = self._key_from(path, "deployments")
            obj = self.deployments.get(key)
            if obj is None:
                raise FakeApiException(404, "not found")
            return FakeResponse(obj)

        raise FakeApiException(404, "not found", f"fake cluster has no handler for {method} {path}")

    def _handle_pod(self, path: str, method: str, kwargs: dict) -> FakeResponse:
        key = self._key_from(path, "pods")
        pod = self.pods.get(key)
        if pod is None:
            raise FakeApiException(404, "not found", "pods \"x\" not found")

        if method == "PATCH":
            body = kwargs.get("body") or {}
            finalizers = ((body.get("metadata") or {}).get("finalizers"))
            if finalizers is not None:
                pod["metadata"]["finalizers"] = list(finalizers)
                # Mirror real behaviour: once the last finalizer is removed from a
                # pod already marked for deletion, the object is removed.
                if not finalizers and pod["metadata"].get("deletionTimestamp"):
                    self.pods.pop(key, None)
            return FakeResponse(pod)

        return FakeResponse(pod)

    def _handle_log(self, path: str, kwargs: dict) -> FakeResponse:
        key = self._key_from(path.split("/log")[0], "pods")
        query = dict(kwargs.get("query_params") or [])
        container = query.get("container", "app")
        previous = query.get("previous") == "true"
        text = self.logs.get((key, container, previous))
        if text is None:
            if previous:
                raise FakeApiException(400, "bad request", "previous terminated container not found")
            text = ""
        if limit := query.get("limitBytes"):
            text = text[: int(limit)]

        class RawResponse:
            def __init__(self, payload: str) -> None:
                self.data = payload.encode("utf-8")

        return RawResponse(text)  # type: ignore[return-value]

    def _handle_events(self, path: str, kwargs: dict) -> FakeResponse:
        namespace = self._namespace_from(path)
        query = dict(kwargs.get("query_params") or [])
        selector = query.get("fieldSelector", "")
        name = selector.split("=")[-1] if "=" in selector else ""
        events = self.events.get(f"{namespace}/{name}", [])
        return FakeResponse({"items": events})

    def _handle_velero(self, path: str, method: str, kwargs: dict) -> FakeResponse:
        if not self.velero_installed:
            raise FakeApiException(404, "not found", "the server could not find the requested resource")

        if method == "POST":
            body = kwargs.get("body") or {}
            name = (body.get("metadata") or {}).get("name", "unnamed")
            backup = {
                "apiVersion": "velero.io/v1", "kind": "Backup",
                "metadata": {"name": name, "namespace": "velero"},
                "spec": body.get("spec", {}),
                "status": {"phase": "InProgress"},
            }
            self.velero_backups[name] = backup
            return FakeResponse(backup)

        name = path.rsplit("/", 1)[-1]
        if name in ("backups", ""):
            return FakeResponse({"items": list(self.velero_backups.values())})
        backup = self.velero_backups.get(name)
        if backup is None:
            raise FakeApiException(404, "not found")
        # Complete on the first status poll so tests do not wait.
        backup["status"] = {
            "phase": "Completed",
            "startTimestamp": "2026-12-08T12:00:00Z",
            "completionTimestamp": "2026-12-08T12:00:04Z",
            "progress": {"totalItems": 4, "itemsBackedUp": 4},
        }
        return FakeResponse(backup)

    @staticmethod
    def _key_from(path: str, resource: str) -> str:
        parts = path.strip("/").split("/")
        try:
            namespace = parts[parts.index("namespaces") + 1]
            name = parts[parts.index(resource) + 1]
            return f"{namespace}/{name}"
        except (ValueError, IndexError):
            return ""

    @staticmethod
    def _namespace_from(path: str) -> str:
        parts = path.strip("/").split("/")
        try:
            return parts[parts.index("namespaces") + 1]
        except (ValueError, IndexError):
            return ""

    # ---- assertions for tests -------------------------------------------

    def write_calls(self) -> list[tuple[str, str]]:
        """Every non-GET call. Used to assert the tool only ever patches finalizers."""
        return [(m, p) for m, p in self.calls if m not in ("GET",)]


def make_fake_kube(cluster: FakeCluster):
    """Build an object that quacks like ``KubeClient`` but talks to the fake."""
    from k8sfact import kube as kube_module
    from k8sfact.kube import KubeClient

    fake_api = FakeApiClient(cluster)

    class FakeKubeClient(KubeClient):
        def __init__(self) -> None:  # noqa: D107 — deliberately skips the real __init__
            self.in_cluster = True
            self.api = fake_api
            self.core = None
            self.apps = None
            self.rbac = None
            self.networking = None
            self.custom = None
            self.version_api = None

        def raw_get(self, path: str, *, timeout: float = 15.0, query: dict | None = None):
            response = fake_api.call_api(path, "GET", query_params=list((query or {}).items()))
            return json.loads(response[0].data.decode("utf-8"))

        def raw_object(self, obj):
            return obj

        def container_log(self, namespace, pod_name, container, *, previous=False,
                          tail_lines=None, limit_bytes=None, timeout=20.0):
            query = {"container": container}
            if previous:
                query["previous"] = "true"
            if limit_bytes:
                query["limitBytes"] = str(limit_bytes)
            response = fake_api.call_api(
                f"/api/v1/namespaces/{namespace}/pods/{pod_name}/log",
                "GET", query_params=list(query.items()),
            )
            return response[0].data.decode("utf-8")

        def patch_pod_finalizers(self, namespace, name, finalizers, *, timeout=10.0):
            response = fake_api.call_api(
                f"/api/v1/namespaces/{namespace}/pods/{name}", "PATCH",
                body={"metadata": {"finalizers": finalizers}},
            )
            return json.loads(response[0].data.decode("utf-8"))

        def close(self) -> None:
            pass

    return FakeKubeClient(), fake_api
