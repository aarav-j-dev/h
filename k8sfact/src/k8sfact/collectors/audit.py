"""
Control-plane audit and cloud activity collectors.

These two collectors acquire the layers that survive the pod and that no
container-level tool can reach. Their evidential value is distinctive: unlike
container logs, which the workload itself writes and an attacker with code
execution can forge, the Kubernetes API audit log and the cloud provider's
activity log are written by components the workload does not control. They are
therefore the strongest attribution evidence in the package.

Capturing a *window* around the trigger rather than a point is deliberate. An
attack is a sequence; the audit record of the request that created a malicious
pod precedes by some interval the Falco rule that fires when the pod executes a
shell. A point-in-time capture would acquire the consequence and miss the cause.
The window is configurable and its bounds are recorded in the manifest so that a
reviewer knows what period was examined, and therefore what an absence of
findings within it does and does not establish.

Backend support: Elasticsearch (the ELK deployment specified in the proposal) and
Azure Monitor Log Analytics (the AKS-native path). Both are optional; where
neither is configured the collectors record the absence as a documented
limitation. An evidence package that states "control-plane audit was not
collected because no backend was configured" is honest; one that silently omits
the layer invites the inference that the layer was empty.
"""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from typing import TYPE_CHECKING

from ..integrity import utcnow_iso
from ..store import artefact_record_from_result
from ..triggers import parse_rfc3339
from .base import CollectionTarget, CollectorResult, EvidenceCollector

if TYPE_CHECKING:  # pragma: no cover
    from ..config import Settings
    from ..store import EvidenceStore
    from ..triggers import TriggerEvent

log = logging.getLogger(__name__)


class _WindowedLogCollector(EvidenceCollector):
    """Shared window computation."""

    def _window(self, event: "TriggerEvent") -> tuple[str, str, str]:
        """Return ``(start_iso, end_iso, basis)`` for the query window.

        Where the trigger timestamp cannot be parsed the window is anchored to
        the receipt time instead, and the basis string records that substitution.
        Silently anchoring to "now" without recording it would misrepresent the
        period examined.
        """
        policy = self.settings.collection
        anchor = parse_rfc3339(event.event_time)
        basis = "trigger event time"
        if anchor is None:
            anchor = parse_rfc3339(event.received_time)
            basis = "trigger receipt time (event time unparseable)"
        if anchor is None:
            from datetime import datetime, timezone

            anchor = datetime.now(timezone.utc)
            basis = "acquisition time (no usable trigger timestamp)"

        start = anchor - timedelta(seconds=policy.audit_window_before_seconds)
        end = anchor + timedelta(seconds=policy.audit_window_after_seconds)
        return start.isoformat(), end.isoformat(), basis


class ControlPlaneAuditCollector(_WindowedLogCollector):
    """Acquire the Kubernetes API audit record for the window around the trigger."""

    layer = "control_plane_audit"
    description = "Kubernetes API server audit events for the window surrounding the detection"
    default_timeout_seconds = 45.0

    def is_available(self) -> tuple[bool, str]:
        if not (os.environ.get("K8SFACT_ELASTIC_URL") or os.environ.get("K8SFACT_LOG_ANALYTICS_WORKSPACE_ID")):
            return False, (
                "no audit log backend configured (set K8SFACT_ELASTIC_URL for the ELK deployment "
                "or K8SFACT_LOG_ANALYTICS_WORKSPACE_ID for AKS); control-plane audit evidence "
                "is outside the acquired package"
            )
        return True, ""

    def collect(self, *, package: Path, target: CollectionTarget, event: "TriggerEvent",
                acquisition_id: str, deadline: float) -> CollectorResult:
        result = self._result()
        start, end, basis = self._window(event)

        # Record the query itself before running it. The query is part of the
        # method and must be reproducible: a reviewer re-running the same query
        # against the same backend should obtain the same result (FSR-7).
        elastic_url = os.environ.get("K8SFACT_ELASTIC_URL", "")
        if elastic_url:
            self._collect_elasticsearch(package, target, result, start, end, basis, deadline, elastic_url)
        else:
            result.gaps.append(
                "Log Analytics audit retrieval requires the Azure SDK and a workspace query; "
                "see docs/implementation-guide for the az monitor query to run manually and bind "
                "into the case record"
            )
            write = self.store.write_json_artefact(package, self.layer, "audit_query_specification.json", {
                "backend": "azure_log_analytics",
                "workspace_id": os.environ.get("K8SFACT_LOG_ANALYTICS_WORKSPACE_ID", ""),
                "window_start": start,
                "window_end": end,
                "window_basis": basis,
                "kql": self._kql(target, start, end),
                "note": (
                    "Query specification recorded so the audit window can be retrieved and verified "
                    "independently. Not executed in-process in this build."
                ),
            })
            result.records.append(
                artefact_record_from_result(
                    "audit_query_specification", self.layer, write,
                    collector=self.name,
                    source_description="specification of the audit query for this acquisition window",
                    acquisition_method="query recorded, not executed",
                    source_stable=True,
                    notes="Supports reproducibility: the exact window and query are preserved.",
                )
            )
        return result

    def _collect_elasticsearch(self, package: Path, target: CollectionTarget, result: CollectorResult,
                               start: str, end: str, basis: str, deadline: float, base_url: str) -> None:
        index = os.environ.get("K8SFACT_ELASTIC_AUDIT_INDEX", "kube-audit-*")
        query = {
            "size": int(os.environ.get("K8SFACT_ELASTIC_MAX_HITS", "5000")),
            "sort": [{"@timestamp": "asc"}],
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": start, "lte": end}}},
                    ],
                    "should": [
                        {"match_phrase": {"objectRef.name": target.pod_name}},
                        {"match_phrase": {"objectRef.namespace": target.namespace}},
                        {"match_phrase": {"message": target.pod_name}},
                    ],
                    "minimum_should_match": 1,
                }
            },
        }

        spec_write = self.store.write_json_artefact(package, self.layer, "audit_query_specification.json", {
            "backend": "elasticsearch",
            "base_url": base_url,
            "index_pattern": index,
            "window_start": start,
            "window_end": end,
            "window_basis": basis,
            "query": query,
        })
        result.records.append(
            artefact_record_from_result(
                "audit_query_specification", self.layer, spec_write,
                collector=self.name,
                source_description="Elasticsearch query issued for the audit window",
                acquisition_method="query preserved verbatim alongside its results",
                source_stable=True,
                notes="Preserved so the retrieval is reproducible and auditable.",
            )
        )

        url = f"{base_url.rstrip('/')}/{urllib.parse.quote(index)}/_search"
        payload = json.dumps(query).encode("utf-8")
        request = urllib.request.Request(url, data=payload, method="POST")
        request.add_header("Content-Type", "application/json")
        if api_key := os.environ.get("K8SFACT_ELASTIC_API_KEY"):
            request.add_header("Authorization", f"ApiKey {api_key}")

        try:
            with urllib.request.urlopen(request, timeout=min(25.0, self._remaining(deadline))) as response:
                body = response.read()
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
            result.errors.append(f"audit backend query failed: {type(exc).__name__}: {exc}")
            result.gaps.append(
                "control-plane audit events not retrieved; attribution of API-level actions "
                "(who created or modified the pod) is outside this evidence package"
            )
            return

        try:
            parsed = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            result.errors.append(f"audit backend returned unparseable response: {exc}")
            return

        hits = (parsed.get("hits") or {}).get("hits") or []
        total = ((parsed.get("hits") or {}).get("total") or {})
        total_value = total.get("value") if isinstance(total, dict) else total

        # Write as JSONL: one audit event per line. This keeps the artefact
        # greppable with standard tools, which supports the transparency criterion,
        # and avoids a single enormous JSON document that must be parsed whole.
        buffer = BytesIO()
        for hit in hits:
            buffer.write(json.dumps(hit.get("_source", hit), sort_keys=True).encode("utf-8") + b"\n")
        buffer.seek(0)

        write = self.store.copy_stream_artefact(package, self.layer, "audit_events.jsonl", buffer)
        result.records.append(
            artefact_record_from_result(
                "audit_events", self.layer, write,
                collector=self.name,
                source_description=f"Kubernetes API audit events, index {index}, window {start} to {end}",
                acquisition_method="Elasticsearch query, results preserved as newline-delimited JSON",
                source_stable=True,
                notes=(
                    f"{len(hits)} event(s) retrieved of {total_value} matching. Written by the API "
                    "server, not by the workload, so not forgeable by an attacker with code "
                    "execution in the container. This is the strongest attribution evidence in "
                    "the package."
                ),
            )
        )

        if isinstance(total_value, int) and total_value > len(hits):
            result.truncated = True
            result.gaps.append(
                f"audit result set truncated: {total_value} events matched, {len(hits)} retrieved. "
                "Increase K8SFACT_ELASTIC_MAX_HITS or narrow the window to acquire the remainder."
            )
        if not hits:
            result.gaps.append(
                "no audit events matched the window and selectors. This may mean no API-level "
                "activity touched the pod in the window, or that audit logging was not capturing "
                "the relevant level — verify the audit policy before drawing a conclusion."
            )

    @staticmethod
    def _kql(target: CollectionTarget, start: str, end: str) -> str:
        """The equivalent KQL for Azure Monitor, recorded for reproducibility."""
        return (
            "AKSAudit\n"
            f"| where TimeGenerated between (datetime({start}) .. datetime({end}))\n"
            f"| where ObjectRef.namespace == '{target.namespace}'\n"
            f"    or ObjectRef.name == '{target.pod_name}'\n"
            "| project TimeGenerated, Verb, User, SourceIps, ObjectRef, ResponseStatus, "
            "RequestURI, UserAgent, Stage, AuditID\n"
            "| order by TimeGenerated asc"
        )


class CloudActivityCollector(_WindowedLogCollector):
    """Acquire the cloud provider's control-plane activity log for the window.

    On AKS this is the Azure Activity Log, which records operations against the
    cluster resource itself: scaling, node pool changes, credential retrieval via
    ``listClusterAdminCredential``. These are actions taken *outside* Kubernetes
    that nonetheless bear directly on a cluster compromise, and they appear in no
    Kubernetes-level log at all. A tool that collects only Kubernetes evidence
    cannot see an attacker who obtained cluster credentials through the cloud
    control plane.
    """

    layer = "cloud_activity"
    description = "Cloud provider control-plane activity log for the detection window"
    default_timeout_seconds = 30.0

    def is_available(self) -> tuple[bool, str]:
        if self.settings.environment_profile != "aks":
            return False, (
                f"environment profile is '{self.settings.environment_profile}'; cloud activity "
                "logging applies to the managed-cluster profile only"
            )
        if not os.environ.get("K8SFACT_AZURE_SUBSCRIPTION_ID"):
            return False, "K8SFACT_AZURE_SUBSCRIPTION_ID not set; cloud activity log not addressable"
        return True, ""

    def collect(self, *, package: Path, target: CollectionTarget, event: "TriggerEvent",
                acquisition_id: str, deadline: float) -> CollectorResult:
        result = self._result()
        start, end, basis = self._window(event)

        subscription = os.environ.get("K8SFACT_AZURE_SUBSCRIPTION_ID", "")
        resource_group = os.environ.get("K8SFACT_AZURE_RESOURCE_GROUP", "")
        cluster = os.environ.get("K8SFACT_AKS_CLUSTER_NAME", "")

        spec = {
            "provider": "azure",
            "subscription_id": subscription,
            "resource_group": resource_group,
            "cluster_name": cluster,
            "window_start": start,
            "window_end": end,
            "window_basis": basis,
            "az_cli_equivalent": (
                f"az monitor activity-log list --subscription {subscription} "
                f"--resource-group {resource_group} "
                f"--start-time {start} --end-time {end} --output json"
            ),
            "operations_of_interest": [
                "Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action",
                "Microsoft.ContainerService/managedClusters/listClusterUserCredential/action",
                "Microsoft.ContainerService/managedClusters/write",
                "Microsoft.ContainerService/managedClusters/agentPools/write",
                "Microsoft.ContainerService/managedClusters/runCommand/action",
            ],
            "rationale": (
                "These operations represent access to the cluster obtained through the cloud "
                "control plane rather than through the Kubernetes API, and are therefore absent "
                "from Kubernetes audit records entirely."
            ),
            "note": (
                "Query specification recorded. Execution requires Azure credentials which are "
                "deliberately not held by the in-cluster collector: granting the collector "
                "subscription-level read access would materially widen its blast radius if it "
                "were itself compromised."
            ),
        }

        write = self.store.write_json_artefact(package, self.layer, "cloud_activity_query_specification.json", spec)
        result.records.append(
            artefact_record_from_result(
                "cloud_activity_query_specification", self.layer, write,
                collector=self.name,
                source_description="Azure Activity Log query specification for the detection window",
                acquisition_method="query recorded for out-of-band execution by the investigator",
                source_stable=True,
                notes=(
                    "Deliberately not executed in-process. The least-privilege argument "
                    "outweighs the convenience of automated retrieval for this layer."
                ),
            )
        )
        result.gaps.append(
            "cloud activity log not retrieved in-process; run the recorded query out of band "
            "and bind the result into the case record"
        )
        return result
