"""
Evidence collectors for K8s-FACT.

Each collector is responsible for one of the evidence layers identified in the
layered model developed in Chapter 5. They share a common interface so that the
orchestrator can run them in volatility order, bound each one independently, and
record a per-collector outcome in the custody ledger.

The layered model exists because the single most consequential finding of the
tool survey in Chapter 4 is that the existing tools each address a subset of the
layers and none addresses all of them. A tool that collects control-plane audit
records cannot answer what a process was doing; a tool that checkpoints container
memory cannot answer which identity created the pod. Evidential completeness
requires the layers to be acquired together and bound into one package, which is
what the orchestrator does.
"""

from .base import CollectorResult, EvidenceCollector, CollectorError
from .k8s_api import PodDescriptorCollector, ClusterContextCollector, ContainerLogCollector
from .runtime import PodRuntimeCollector
from .velero import VolumeSnapshotCollector
from .audit import ControlPlaneAuditCollector, CloudActivityCollector

ALL_COLLECTORS = (
    PodRuntimeCollector,
    ContainerLogCollector,
    PodDescriptorCollector,
    ClusterContextCollector,
    VolumeSnapshotCollector,
    ControlPlaneAuditCollector,
    CloudActivityCollector,
)

__all__ = [
    "CollectorResult",
    "EvidenceCollector",
    "CollectorError",
    "PodRuntimeCollector",
    "ContainerLogCollector",
    "PodDescriptorCollector",
    "ClusterContextCollector",
    "VolumeSnapshotCollector",
    "ControlPlaneAuditCollector",
    "CloudActivityCollector",
    "ALL_COLLECTORS",
]
