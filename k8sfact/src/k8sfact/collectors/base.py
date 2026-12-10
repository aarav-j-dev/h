"""
Collector base class and shared contract.

Every collector must satisfy three properties that follow directly from the
forensic soundness requirements.

*Bounded.* A collector is given a deadline and must return by it. The deadline
exists because acquisition is racing pod destruction; a collector that blocks
indefinitely on a slow API call does not merely fail, it causes the whole
acquisition to fail and the evidence to be lost. Collectors therefore return
partial results with a recorded truncation rather than hanging (FSR-2, FSR-3).

*Self-reporting.* A collector reports what it acquired, what it could not
acquire, and why. ``CollectorResult.errors`` and ``CollectorResult.gaps`` are
not incidental logging: they are the mechanism by which the evidence package
documents its own incompleteness. A package that silently omits a layer is
evidentially weaker than one that records the omission and its cause, because
the latter lets an investigator reason about what is missing (FSR-8).

*Non-mutating.* No collector may alter the state of the subject beyond the
unavoidable observer effect of reading it. Collectors do not restart containers,
do not exec commands that write to the container filesystem, and do not modify
Kubernetes objects — with the single, deliberate exception of the finalizer that
the termination interposer adds and removes, which is documented in the manifest
as a known perturbation (FSR-9).
"""

from __future__ import annotations

import abc
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from ..integrity import ArtefactRecord, utcnow_iso

if TYPE_CHECKING:  # pragma: no cover
    from ..config import Settings
    from ..store import EvidenceStore
    from ..triggers import TriggerEvent

log = logging.getLogger(__name__)


class CollectorError(Exception):
    """Raised for a collector failure that should be recorded, not propagated."""


@dataclass
class CollectionTarget:
    """What an acquisition is about."""

    namespace: str
    pod_name: str
    container_name: str = ""
    container_id: str = ""
    node_name: str = ""
    # Populated by the descriptor collector once the pod object is read, and then
    # available to later collectors. Collectors must tolerate it being None,
    # because the pod may already have been destroyed before acquisition began —
    # which is itself the central finding the tool is designed to prevent.
    pod_object: dict | None = None

    @property
    def key(self) -> str:
        return f"{self.namespace}/{self.pod_name}"


@dataclass
class CollectorResult:
    """Outcome of one collector's run."""

    collector: str
    layer: str
    records: list[ArtefactRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    skipped: bool = False
    skip_reason: str = ""
    truncated: bool = False
    started: str = field(default_factory=utcnow_iso)
    completed: str = ""
    duration_ms: float = 0.0

    @property
    def outcome(self) -> str:
        if self.skipped:
            return "refused"
        if self.errors and not self.records:
            return "failure"
        if self.errors or self.gaps or self.truncated:
            return "partial"
        return "success"

    def summary(self) -> str:
        parts = [f"{len(self.records)} artefact(s)"]
        if self.truncated:
            parts.append("truncated")
        if self.gaps:
            parts.append(f"{len(self.gaps)} gap(s)")
        if self.errors:
            parts.append(f"{len(self.errors)} error(s)")
        return ", ".join(parts)


class EvidenceCollector(abc.ABC):
    """Abstract collector."""

    #: Layer identifier, matching an entry in ``CollectionPolicy.layers``.
    layer: str = ""
    #: Human-readable description used in the manifest and the report.
    description: str = ""
    #: Default per-collector deadline. The orchestrator may shorten this when the
    #: remaining termination grace period is less than the default.
    default_timeout_seconds: float = 20.0

    def __init__(self, settings: "Settings", store: "EvidenceStore") -> None:
        self.settings = settings
        self.store = store

    @property
    def name(self) -> str:
        return type(self).__name__

    def is_available(self) -> tuple[bool, str]:
        """Whether this collector can run in the current environment.

        Returning ``(False, reason)`` causes the orchestrator to record a skip
        with that reason rather than attempting and failing. The distinction
        matters: "not attempted because no CSI snapshot driver is installed" is a
        documented scope limitation, whereas "attempted and failed" invites the
        question of whether the failure was transient.
        """
        return True, ""

    @abc.abstractmethod
    def collect(
        self,
        *,
        package: Path,
        target: CollectionTarget,
        event: "TriggerEvent",
        acquisition_id: str,
        deadline: float,
    ) -> CollectorResult:
        """Acquire this layer. Must not raise; record failures in the result."""

    # ---- helpers available to subclasses --------------------------------

    def _result(self) -> CollectorResult:
        return CollectorResult(collector=self.name, layer=self.layer)

    @staticmethod
    def _finish(result: CollectorResult, started_monotonic: float) -> CollectorResult:
        result.completed = utcnow_iso()
        result.duration_ms = (time.monotonic() - started_monotonic) * 1000.0
        return result

    @staticmethod
    def _remaining(deadline: float) -> float:
        """Seconds left before the deadline, floored at zero."""
        return max(0.0, deadline - time.monotonic())

    @staticmethod
    def _expired(deadline: float) -> bool:
        return time.monotonic() >= deadline

    def run(
        self,
        *,
        package: Path,
        target: CollectionTarget,
        event: "TriggerEvent",
        acquisition_id: str,
        deadline: float,
    ) -> CollectorResult:
        """Run with availability check and exception containment.

        The containment is deliberate. An unhandled exception in one collector
        must not abort the acquisition, because the layers are independent and a
        package containing six of seven layers is far more useful than no package
        at all. The exception is recorded as an error on the result, so it appears
        in the manifest and the custody ledger rather than only in the logs.
        """
        started = time.monotonic()
        result = self._result()

        available, reason = self.is_available()
        if not available:
            result.skipped = True
            result.skip_reason = reason
            log.info("collector %s skipped: %s", self.name, reason)
            return self._finish(result, started)

        if self._expired(deadline):
            result.skipped = True
            result.skip_reason = "deadline exhausted before collector started"
            return self._finish(result, started)

        try:
            produced = self.collect(
                package=package,
                target=target,
                event=event,
                acquisition_id=acquisition_id,
                deadline=deadline,
            )
            produced.started = result.started
            return self._finish(produced, started)
        except Exception as exc:  # noqa: BLE001 — containment is the point
            log.exception("collector %s raised", self.name)
            result.errors.append(f"{type(exc).__name__}: {exc}")
            return self._finish(result, started)
