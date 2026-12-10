"""
Trigger evaluation for K8s-FACT.

A trigger is a detection event — in the reference deployment, a Falco rule firing
delivered by Falcosidekick — that may or may not warrant an acquisition. This
module turns an incoming event into a normalised ``TriggerEvent`` and decides,
against the configured policy, whether to acquire.

Two design decisions here are worth stating because they are defended in the
dissertation.

**Falcosidekick webhook rather than the Falco gRPC API.** Falco deprecated its
embedded gRPC server and gRPC output in version 0.43.0, directing users to
Falcosidekick instead. Building against the deprecated interface would have
produced an artefact with a known expiry date. The webhook transport also has the
incidental forensic advantage that the delivered payload is a complete JSON
document which can be preserved verbatim as the trigger artefact, establishing
exactly what the tool was told and when.

**Decisions are recorded, including negative ones.** Every evaluated trigger is
logged with its outcome and the reason, whether or not acquisition followed. An
investigator asked why a particular event produced no evidence package can then
point to the recorded suppression reason, rather than to an absence of records.
This is the difference between a documented limitation and an unexplained gap.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any

from .config import TriggerPolicy
from .integrity import canonical_json, sha256_bytes, utcnow_iso

# Falco populates output_fields with the k8s metadata when the k8smeta plugin or
# container engine enrichment is active. Several key spellings have been used
# across Falco versions, so all are accepted and the first present wins.
POD_NAME_KEYS = ("k8s.pod.name", "k8s_pod_name", "k8s.pod")
NAMESPACE_KEYS = ("k8s.ns.name", "k8s_ns_name", "k8s.namespace.name")
CONTAINER_ID_KEYS = ("container.id", "container_id")
CONTAINER_NAME_KEYS = ("container.name", "container_name")
NODE_KEYS = ("k8s.node.name", "hostname")


@dataclass
class TriggerEvent:
    """A normalised detection event."""

    rule: str
    priority: str
    message: str
    event_time: str
    received_time: str
    pod_name: str = ""
    namespace: str = ""
    container_id: str = ""
    container_name: str = ""
    node_name: str = ""
    source: str = "falco"
    tags: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)

    @property
    def pod_key(self) -> str:
        return f"{self.namespace}/{self.pod_name}" if self.pod_name else ""

    def reference(self) -> str:
        """A stable, short identifier for this trigger.

        Derived from the content of the event rather than assigned sequentially,
        so that the same event delivered twice (Falcosidekick retries on
        non-2xx) yields the same reference and can be recognised as a duplicate.
        """
        basis = canonical_json(
            {
                "rule": self.rule,
                "event_time": self.event_time,
                "pod": self.pod_key,
                "container_id": self.container_id,
                "message": self.message,
            }
        )
        return hashlib.sha256(basis).hexdigest()[:16]

    def to_dict(self) -> dict:
        return asdict(self)


def _first(fields: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = fields.get(key)
        if value:
            return str(value)
    return ""


def parse_falco_event(payload: dict) -> TriggerEvent:
    """Normalise a Falcosidekick/Falco JSON alert.

    Falco's ``time`` field is RFC 3339 with nanosecond precision. It is retained
    as delivered rather than reformatted, because the detection timestamp is
    evidence in its own right and reformatting introduces an opportunity for
    precision loss. ``received_time`` is recorded separately so that the
    detection-to-receipt interval is measurable — a component of the end-to-end
    latency reported against FSR-2.
    """
    fields = payload.get("output_fields") or {}
    event_time = str(payload.get("time") or "")
    if not event_time:
        event_time = utcnow_iso()

    return TriggerEvent(
        rule=str(payload.get("rule") or "unknown-rule"),
        priority=str(payload.get("priority") or "Informational"),
        message=str(payload.get("output") or ""),
        event_time=event_time,
        received_time=utcnow_iso(),
        pod_name=_first(fields, POD_NAME_KEYS),
        namespace=_first(fields, NAMESPACE_KEYS),
        container_id=_first(fields, CONTAINER_ID_KEYS),
        container_name=_first(fields, CONTAINER_NAME_KEYS),
        node_name=_first(fields, NODE_KEYS) or str(payload.get("hostname") or ""),
        source=str(payload.get("source") or "falco"),
        tags=list(payload.get("tags") or []),
        raw=payload,
    )


@dataclass
class TriggerDecision:
    """The outcome of evaluating a trigger against policy."""

    acquire: bool
    reason: str
    rule: str
    priority: str
    pod_key: str
    trigger_reference: str
    evaluated_at: str = field(default_factory=utcnow_iso)
    policy_fingerprint: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class TriggerEvaluator:
    """Stateful policy evaluator with cooldown and rate limiting.

    State is in memory. A collector restart therefore clears the cooldown table,
    which could permit a burst of duplicate acquisitions immediately after a
    restart. This is an accepted limitation rather than a defect: persisting the
    cooldown table would add a failure mode in which stale state suppresses a
    genuine acquisition, and losing evidence is the worse outcome of the two.
    The limitation is documented in Chapter 7.
    """

    def __init__(self, policy: TriggerPolicy, *, policy_fingerprint: str = "") -> None:
        self.policy = policy
        self.policy_fingerprint = policy_fingerprint
        self._last_acquired: dict[str, float] = {}
        self._recent_acquisitions: deque[float] = deque()
        self._seen_references: dict[str, float] = {}
        self._lock = threading.Lock()
        self._redaction = [re.compile(p) for p in ()]

    def evaluate(self, event: TriggerEvent, *, now: float | None = None) -> TriggerDecision:
        now = time.monotonic() if now is None else now
        reference = event.reference()

        def decision(acquire: bool, reason: str) -> TriggerDecision:
            return TriggerDecision(
                acquire=acquire,
                reason=reason,
                rule=event.rule,
                priority=event.priority,
                pod_key=event.pod_key,
                trigger_reference=reference,
                policy_fingerprint=self.policy_fingerprint,
            )

        with self._lock:
            # Explicit suppression list is evaluated first so that the tool's own
            # activity can never induce acquisition, regardless of priority.
            if event.rule in self.policy.never_acquire_rules:
                return decision(False, f"rule '{event.rule}' is on the never-acquire list")

            if event.namespace and event.namespace in self.policy.excluded_namespaces:
                return decision(False, f"namespace '{event.namespace}' is excluded by policy")

            # Idempotency: Falcosidekick retries deliveries that do not return 2xx,
            # so the same event can arrive more than once. Re-acquiring would
            # produce two packages describing one event and inflate the apparent
            # incident volume.
            if (seen_at := self._seen_references.get(reference)) is not None:
                if now - seen_at < max(self.policy.per_pod_cooldown_seconds, 60):
                    return decision(False, f"duplicate delivery of trigger {reference}")

            on_allowlist = event.rule in self.policy.always_acquire_rules
            if not on_allowlist and not self.policy.meets_threshold(event.priority):
                return decision(
                    False,
                    f"priority '{event.priority}' below threshold "
                    f"'{self.policy.priority_threshold}' and rule not on allow-list",
                )

            if not event.pod_name:
                # Without pod identity the tool cannot target an acquisition. The
                # event is still preserved as an orphan trigger so the detection
                # is not lost, but no pod-scoped package can be produced.
                return decision(False, "event carries no Kubernetes pod identity; recorded as orphan trigger")

            self._prune_rate_window(now)
            if len(self._recent_acquisitions) >= self.policy.max_acquisitions_per_minute:
                return decision(
                    False,
                    f"global rate limit of {self.policy.max_acquisitions_per_minute}/min reached; "
                    "trigger recorded but acquisition suppressed",
                )

            last = self._last_acquired.get(event.pod_key)
            if last is not None and (now - last) < self.policy.per_pod_cooldown_seconds:
                remaining = int(self.policy.per_pod_cooldown_seconds - (now - last))
                return decision(
                    False,
                    f"pod '{event.pod_key}' within {self.policy.per_pod_cooldown_seconds}s cooldown "
                    f"({remaining}s remaining)",
                )

            self._last_acquired[event.pod_key] = now
            self._recent_acquisitions.append(now)
            self._seen_references[reference] = now
            self._gc(now)
            basis = "rule on always-acquire list" if on_allowlist else f"priority '{event.priority}' meets threshold"
            return decision(True, f"acquisition authorised: {basis}")

    def _prune_rate_window(self, now: float) -> None:
        while self._recent_acquisitions and now - self._recent_acquisitions[0] > 60.0:
            self._recent_acquisitions.popleft()

    def _gc(self, now: float) -> None:
        """Bound the memory used by dedup state.

        Left unbounded, a long-running collector in a cluster with high pod churn
        would accumulate one entry per pod seen for the lifetime of the process.
        """
        horizon = max(self.policy.per_pod_cooldown_seconds * 4, 3600)
        if len(self._seen_references) > 10000:
            self._seen_references = {k: v for k, v in self._seen_references.items() if now - v < horizon}
        if len(self._last_acquired) > 10000:
            self._last_acquired = {k: v for k, v in self._last_acquired.items() if now - v < horizon}


def parse_rfc3339(value: str) -> datetime | None:
    """Parse Falco's timestamps, tolerating nanosecond precision.

    ``datetime.fromisoformat`` rejects more than six fractional digits before
    Python 3.11 and Falco emits nine, so the fraction is truncated rather than
    the parse being allowed to fail. Truncation loses sub-microsecond precision,
    which is immaterial relative to the millisecond-scale latencies being
    measured, but the alternative — discarding the timestamp — would not be.
    """
    if not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    match = re.match(r"^(.*\.\d{1,6})\d*([+-]\d{2}:\d{2})?$", text)
    if match:
        text = match.group(1) + (match.group(2) or "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def detection_latency_ms(event: TriggerEvent) -> float | None:
    """Interval between Falco emitting the event and the tool receiving it."""
    emitted = parse_rfc3339(event.event_time)
    received = parse_rfc3339(event.received_time)
    if emitted is None or received is None:
        return None
    return (received - emitted).total_seconds() * 1000.0
