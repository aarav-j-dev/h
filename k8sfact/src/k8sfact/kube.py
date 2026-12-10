"""
Kubernetes client wrapper for K8s-FACT.

Wraps the official ``kubernetes`` Python client to provide three things the raw
client does not:

* **In-cluster and out-of-cluster configuration resolution** in one call, so the
  same code path runs in the collector pod and on an investigator's workstation
  during verification.
* **Serialisation that preserves the object as the API server returned it.** The
  client deserialises into Python model objects with camelCase keys mapped to
  snake_case attributes. Writing those objects out would produce a document that
  does not match what the API server actually served, which weakens its
  evidential value — a reviewer comparing the artefact against a live ``kubectl
  get -o json`` would see spurious differences. ``raw_object`` therefore returns
  the untransformed response body.
* **Deadline-aware calls**, so that a slow API server cannot consume the
  termination grace period.

A note on the observer effect: every read performed here is itself recorded in
the cluster's own API audit log. That is a feature rather than a problem. It
means the tool's activity is independently attested by a log it does not control,
which answers the objection that a self-logging tool's records are unverifiable.
The audit collector deliberately captures the window containing the tool's own
reads for exactly this reason.
"""

from __future__ import annotations

import json
import logging
import threading
from typing import Any, Iterator

log = logging.getLogger(__name__)

try:
    from kubernetes import client as k8s_client, config as k8s_config, watch as k8s_watch
    from kubernetes.client.rest import ApiException

    KUBERNETES_AVAILABLE = True
except ImportError:  # pragma: no cover
    KUBERNETES_AVAILABLE = False
    k8s_client = None  # type: ignore[assignment]
    k8s_config = None  # type: ignore[assignment]
    k8s_watch = None  # type: ignore[assignment]

    class ApiException(Exception):  # type: ignore[no-redef]
        status: int = 0
        body: str = ""


class KubeUnavailable(RuntimeError):
    """Raised when no Kubernetes API connection can be established."""


class KubeClient:
    """Thin, deadline-aware Kubernetes facade."""

    def __init__(self, *, kubeconfig: str | None = None, context: str | None = None) -> None:
        if not KUBERNETES_AVAILABLE:
            raise KubeUnavailable("the 'kubernetes' Python package is not installed")

        self._lock = threading.Lock()
        self.in_cluster = False
        try:
            k8s_config.load_incluster_config()
            self.in_cluster = True
            log.info("using in-cluster Kubernetes configuration")
        except Exception:  # noqa: BLE001
            try:
                k8s_config.load_kube_config(config_file=kubeconfig, context=context)
                log.info("using kubeconfig Kubernetes configuration")
            except Exception as exc:  # noqa: BLE001
                raise KubeUnavailable(f"no usable Kubernetes configuration: {exc}") from exc

        self.api = k8s_client.ApiClient()
        self.core = k8s_client.CoreV1Api(self.api)
        self.apps = k8s_client.AppsV1Api(self.api)
        self.rbac = k8s_client.RbacAuthorizationV1Api(self.api)
        self.networking = k8s_client.NetworkingV1Api(self.api)
        self.custom = k8s_client.CustomObjectsApi(self.api)
        self.version_api = k8s_client.VersionApi(self.api)

    # ---- raw access ----------------------------------------------------

    def raw_get(self, path: str, *, timeout: float = 15.0, query: dict | None = None) -> Any:
        """GET an API path and return the parsed JSON exactly as served.

        ``_preload_content=False`` prevents the client from deserialising into a
        model object, so the bytes returned are the API server's own response.
        """
        params = list((query or {}).items())
        response = self.api.call_api(
            path,
            "GET",
            query_params=params,
            auth_settings=["BearerToken"],
            response_type="object",
            _preload_content=False,
            _request_timeout=timeout,
        )
        body = response[0].data if isinstance(response, tuple) else response.data
        if isinstance(body, bytes):
            return json.loads(body.decode("utf-8"))
        return json.loads(body)

    def raw_object(self, obj: Any) -> Any:
        """Serialise a client model object back to its API representation."""
        return self.api.sanitize_for_serialization(obj)

    # ---- targeted reads ------------------------------------------------

    def server_version(self, *, timeout: float = 10.0) -> dict:
        return self.raw_get("/version", timeout=timeout)

    def get_pod(self, namespace: str, name: str, *, timeout: float = 10.0) -> dict | None:
        try:
            return self.raw_get(f"/api/v1/namespaces/{namespace}/pods/{name}", timeout=timeout)
        except ApiException as exc:
            if getattr(exc, "status", 0) == 404:
                return None
            raise

    def list_pod_events(self, namespace: str, pod_name: str, *, timeout: float = 10.0) -> dict:
        """Events referencing this pod.

        Uses a field selector rather than listing all events and filtering
        client-side; on a busy cluster the unfiltered list can be tens of
        megabytes and would consume the acquisition budget.
        """
        return self.raw_get(
            f"/api/v1/namespaces/{namespace}/events",
            timeout=timeout,
            query={"fieldSelector": f"involvedObject.name={pod_name}", "limit": "500"},
        )

    def container_log(
        self,
        namespace: str,
        pod_name: str,
        container: str,
        *,
        previous: bool = False,
        tail_lines: int | None = None,
        limit_bytes: int | None = None,
        timeout: float = 20.0,
    ) -> str:
        """Read a container's log.

        ``previous=True`` reads the log of the *terminated* previous instance of
        the container. This matters more than it may appear: when an attacker's
        activity causes a container to crash and be restarted, the evidence of
        the activity is in the previous instance's log, and a tool that reads
        only the current log captures the aftermath rather than the event.
        ``limitBytes`` is passed so a verbose container cannot exhaust the
        acquisition deadline.
        """
        query: dict[str, str] = {"container": container, "timestamps": "true"}
        if previous:
            query["previous"] = "true"
        if tail_lines:
            query["tailLines"] = str(tail_lines)
        if limit_bytes:
            query["limitBytes"] = str(limit_bytes)

        response = self.api.call_api(
            f"/api/v1/namespaces/{namespace}/pods/{pod_name}/log",
            "GET",
            query_params=list(query.items()),
            auth_settings=["BearerToken"],
            response_type="str",
            _preload_content=False,
            _request_timeout=timeout,
        )
        body = response[0].data if isinstance(response, tuple) else response.data
        return body.decode("utf-8", errors="replace") if isinstance(body, bytes) else str(body)

    def owner_chain(self, namespace: str, pod: dict, *, timeout: float = 10.0, max_depth: int = 6) -> list[dict]:
        """Walk ownerReferences from the pod up to the root controller.

        Attribution in Kubernetes is indirect: a pod is usually created by a
        ReplicaSet created by a Deployment. Recording only the pod loses the
        answer to "what was supposed to be running here?", which is the baseline
        against which anomalous containers are identified. The walk is depth-
        bounded because a malformed or adversarially-constructed ownerReference
        cycle would otherwise loop.
        """
        chain: list[dict] = []
        current = pod
        seen: set[tuple[str, str]] = set()

        for _ in range(max_depth):
            owners = (current.get("metadata") or {}).get("ownerReferences") or []
            if not owners:
                break
            owner = next((o for o in owners if o.get("controller")), owners[0])
            kind = owner.get("kind", "")
            name = owner.get("name", "")
            if not kind or not name or (kind, name) in seen:
                break
            seen.add((kind, name))

            path = self._owner_path(kind, namespace, name, owner.get("apiVersion", ""))
            if path is None:
                chain.append({"kind": kind, "name": name, "resolved": False, "reason": "unsupported kind"})
                break
            try:
                obj = self.raw_get(path, timeout=timeout)
            except ApiException as exc:
                chain.append(
                    {
                        "kind": kind,
                        "name": name,
                        "resolved": False,
                        "reason": f"HTTP {getattr(exc, 'status', '?')}",
                    }
                )
                break
            chain.append({"kind": kind, "name": name, "resolved": True, "object": obj})
            current = obj
        return chain

    @staticmethod
    def _owner_path(kind: str, namespace: str, name: str, api_version: str) -> str | None:
        apps = {"ReplicaSet": "replicasets", "Deployment": "deployments",
                "StatefulSet": "statefulsets", "DaemonSet": "daemonsets"}
        batch = {"Job": "jobs", "CronJob": "cronjobs"}
        if kind in apps:
            return f"/apis/apps/v1/namespaces/{namespace}/{apps[kind]}/{name}"
        if kind in batch:
            group = "batch/v1"
            return f"/apis/{group}/namespaces/{namespace}/{batch[kind]}/{name}"
        if kind == "Pod":
            return f"/api/v1/namespaces/{namespace}/pods/{name}"
        return None

    def service_account(self, namespace: str, name: str, *, timeout: float = 10.0) -> dict | None:
        try:
            return self.raw_get(f"/api/v1/namespaces/{namespace}/serviceaccounts/{name}", timeout=timeout)
        except ApiException:
            return None

    def role_bindings_for_subject(self, namespace: str, sa_name: str, *, timeout: float = 15.0) -> list[dict]:
        """Find RoleBindings and ClusterRoleBindings naming this service account.

        This answers the privilege question: what could the compromised workload
        do? It is a frequent gap in container incident records, where the pod is
        documented but its effective authority is not, leaving the blast radius
        unassessed.
        """
        found: list[dict] = []
        for path, scope in (
            (f"/apis/rbac.authorization.k8s.io/v1/namespaces/{namespace}/rolebindings", "RoleBinding"),
            ("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "ClusterRoleBinding"),
        ):
            try:
                listing = self.raw_get(path, timeout=timeout)
            except ApiException as exc:
                found.append({"scope": scope, "error": f"HTTP {getattr(exc, 'status', '?')}"})
                continue
            for item in listing.get("items", []):
                for subject in item.get("subjects") or []:
                    if subject.get("kind") == "ServiceAccount" and subject.get("name") == sa_name:
                        if scope == "ClusterRoleBinding" or subject.get("namespace", namespace) == namespace:
                            found.append({"scope": scope, "object": item})
                            break
        return found

    def network_policies(self, namespace: str, *, timeout: float = 10.0) -> dict:
        return self.raw_get(f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies", timeout=timeout)

    def get_node(self, name: str, *, timeout: float = 10.0) -> dict | None:
        try:
            return self.raw_get(f"/api/v1/nodes/{name}", timeout=timeout)
        except ApiException:
            return None

    # ---- mutation (finalizer only) -------------------------------------

    def patch_pod_finalizers(self, namespace: str, name: str, finalizers: list[str], *, timeout: float = 10.0) -> dict:
        """Replace the pod's finalizer list.

        This is the only write the tool performs on cluster state. A JSON merge
        patch on ``metadata.finalizers`` is used rather than a full update to
        minimise the chance of clobbering a concurrent change made by a
        controller, which would be both an operational hazard and a perturbation
        of the evidential system.
        """
        response = self.api.call_api(
            f"/api/v1/namespaces/{namespace}/pods/{name}",
            "PATCH",
            body={"metadata": {"finalizers": finalizers}},
            header_params={"Content-Type": "application/merge-patch+json"},
            auth_settings=["BearerToken"],
            response_type="object",
            _request_timeout=timeout,
        )
        return response[0] if isinstance(response, tuple) else response

    def watch_pods(self, namespace: str | None = None, *, timeout_seconds: int = 300) -> Iterator[dict]:
        """Watch pod events, yielding raw dicts.

        A watch rather than a poll: polling at an interval short enough to catch
        a pod whose grace period is 30 seconds would place a continuous load on
        the API server, and polling at a longer interval would miss the pod,
        which is the failure mode the tool exists to eliminate.
        """
        watcher = k8s_watch.Watch()
        kwargs: dict[str, Any] = {"timeout_seconds": timeout_seconds}
        if namespace:
            stream = watcher.stream(self.core.list_namespaced_pod, namespace, **kwargs)
        else:
            stream = watcher.stream(self.core.list_pod_for_all_namespaces, **kwargs)
        for event in stream:
            yield {
                "type": event.get("type"),
                "object": self.raw_object(event.get("object")),
            }

    def close(self) -> None:
        try:
            self.api.close()
        except Exception:  # noqa: BLE001
            pass
