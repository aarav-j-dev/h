"""
Webhook receiver for Falcosidekick deliveries.

A small HTTP service with three endpoints:

``POST /falco``
    Receives a Falco alert. Authenticates it, normalises it, evaluates it against
    policy and — if authorised — queues an acquisition. Returns promptly.

``GET /healthz`` and ``GET /readyz``
    Liveness and readiness, so the collector can be managed as a normal
    Kubernetes workload.

``GET /metrics``
    Plain-text counters for the experimental measurements in Chapter 6.

The webhook returns **202 Accepted immediately** and performs acquisition on a
worker thread. This is the single most important design decision in this module.
Falcosidekick treats a non-2xx or slow response as a delivery failure and retries;
if the handler blocked for the duration of an acquisition, a burst of detections
during an attack would queue behind one another in Falcosidekick, each retrying,
and the detections would be delivered minutes after the pods they describe had
been destroyed. Accepting fast and acquiring asynchronously decouples detection
throughput from acquisition latency.

The queue is bounded and the rejection path is explicit. An unbounded queue under
sustained load would consume the collector's memory until it was evicted, losing
both the queue and the collector. A bounded queue that rejects — and records the
rejection — degrades predictably, and the recorded rejection means the resulting
evidential gap is documented rather than invisible.
"""

from __future__ import annotations

import hmac
import logging
import queue
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from flask import Flask, Response, jsonify, request

from .config import Settings
from .integrity import utcnow_iso
from .orchestrator import AcquisitionOrchestrator
from .triggers import TriggerEvaluator, parse_falco_event

log = logging.getLogger(__name__)

MAX_QUEUE_DEPTH = 256
MAX_BODY_BYTES = 2 * 1024 * 1024


@dataclass
class Counters:
    """Measurement counters. These populate the Chapter 6 results tables."""

    triggers_received: int = 0
    triggers_rejected_auth: int = 0
    triggers_rejected_malformed: int = 0
    triggers_suppressed: int = 0
    acquisitions_queued: int = 0
    acquisitions_rejected_queue_full: int = 0
    acquisitions_started: int = 0
    acquisitions_completed: int = 0
    acquisitions_failed: int = 0
    suppression_reasons: dict[str, int] = field(default_factory=dict)
    acquisition_durations_ms: list[float] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def bump(self, name: str, amount: int = 1) -> None:
        with self._lock:
            setattr(self, name, getattr(self, name) + amount)

    def note_suppression(self, reason: str) -> None:
        # Bucket by the leading clause so the distribution is readable rather than
        # one bucket per unique pod name.
        key = reason.split(":")[0].split("(")[0].strip()[:80]
        with self._lock:
            self.suppression_reasons[key] = self.suppression_reasons.get(key, 0) + 1

    def note_duration(self, ms: float) -> None:
        with self._lock:
            # Bounded: a long-running collector would otherwise accumulate one
            # float per acquisition indefinitely.
            if len(self.acquisition_durations_ms) >= 10000:
                self.acquisition_durations_ms.pop(0)
            self.acquisition_durations_ms.append(ms)

    def snapshot(self) -> dict:
        with self._lock:
            durations = sorted(self.acquisition_durations_ms)
            summary: dict[str, Any] = {
                "triggers_received": self.triggers_received,
                "triggers_rejected_auth": self.triggers_rejected_auth,
                "triggers_rejected_malformed": self.triggers_rejected_malformed,
                "triggers_suppressed": self.triggers_suppressed,
                "acquisitions_queued": self.acquisitions_queued,
                "acquisitions_rejected_queue_full": self.acquisitions_rejected_queue_full,
                "acquisitions_started": self.acquisitions_started,
                "acquisitions_completed": self.acquisitions_completed,
                "acquisitions_failed": self.acquisitions_failed,
                "suppression_reasons": dict(self.suppression_reasons),
            }
        if durations:
            summary["acquisition_duration_ms"] = {
                "count": len(durations),
                "min": round(durations[0], 2),
                "p50": round(durations[len(durations) // 2], 2),
                "p95": round(durations[min(len(durations) - 1, int(len(durations) * 0.95))], 2),
                "max": round(durations[-1], 2),
                "mean": round(sum(durations) / len(durations), 2),
            }
        return summary


def create_app(settings: Settings, orchestrator: AcquisitionOrchestrator | None = None) -> Flask:
    """Build the Flask application and its worker pool."""
    app = Flask("k8sfact")
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES

    orch = orchestrator or AcquisitionOrchestrator(settings)
    evaluator = TriggerEvaluator(settings.trigger, policy_fingerprint=settings.fingerprint())
    counters = Counters()
    work: queue.Queue = queue.Queue(maxsize=MAX_QUEUE_DEPTH)
    started_at = utcnow_iso()

    orch.start()

    def worker() -> None:
        while True:
            item = work.get()
            if item is None:
                work.task_done()
                return
            event, decision = item
            counters.bump("acquisitions_started")
            begin = time.monotonic()
            try:
                orch.acquire(event, decision)
                counters.bump("acquisitions_completed")
            except Exception:  # noqa: BLE001
                log.exception("acquisition failed for %s", event.pod_key)
                counters.bump("acquisitions_failed")
                # Record the failure in the custody ledger. An acquisition that
                # failed without leaving a record would be indistinguishable from
                # one that never happened.
                try:
                    orch.ledger.record(
                        activity="acquisition",
                        action="acquisition_failed",
                        outcome="failure",
                        acquisition_id="unsealed",
                        subject=event.pod_key,
                        detail=f"rule '{event.rule}'",
                        error="unhandled exception during acquisition; see collector logs",
                        trigger_reference=decision.trigger_reference,
                    )
                except Exception:  # noqa: BLE001
                    log.exception("could not record acquisition failure in the ledger")
            finally:
                counters.note_duration((time.monotonic() - begin) * 1000.0)
                work.task_done()

    workers = [
        threading.Thread(target=worker, name=f"k8sfact-acquire-{i}", daemon=True)
        for i in range(2)
    ]
    for thread in workers:
        thread.start()

    app.config["K8SFACT_QUEUE"] = work
    app.config["K8SFACT_COUNTERS"] = counters
    app.config["K8SFACT_ORCHESTRATOR"] = orch

    # ---- endpoints ----------------------------------------------------

    @app.post("/falco")
    def falco_webhook() -> Response | tuple[Response, int]:
        counters.bump("triggers_received")

        if not _authenticate(settings):
            counters.bump("triggers_rejected_auth")
            log.warning("rejected webhook delivery with invalid or absent shared secret")
            return jsonify({"status": "unauthorised"}), 401

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            counters.bump("triggers_rejected_malformed")
            return jsonify({"status": "malformed", "detail": "body is not a JSON object"}), 400

        try:
            event = parse_falco_event(payload)
        except Exception as exc:  # noqa: BLE001
            counters.bump("triggers_rejected_malformed")
            log.warning("could not normalise Falco payload: %s", exc)
            return jsonify({"status": "malformed", "detail": "payload could not be normalised"}), 400

        decision = evaluator.evaluate(event)

        if not decision.acquire:
            counters.bump("triggers_suppressed")
            counters.note_suppression(decision.reason)
            # Logged at info, not debug: the reason a detection produced no
            # evidence package must be recoverable afterwards.
            log.info("trigger suppressed for %s: %s", event.pod_key or "<no pod>", decision.reason)
            return jsonify({
                "status": "suppressed",
                "reason": decision.reason,
                "trigger_reference": decision.trigger_reference,
            }), 202

        try:
            work.put_nowait((event, decision))
            counters.bump("acquisitions_queued")
        except queue.Full:
            counters.bump("acquisitions_rejected_queue_full")
            log.error(
                "acquisition queue full (%d); rejecting trigger for %s. Evidence for this "
                "detection will not be acquired.", MAX_QUEUE_DEPTH, event.pod_key,
            )
            try:
                orch.ledger.record(
                    activity="identification",
                    action="trigger_dropped_queue_full",
                    outcome="failure",
                    acquisition_id="not-started",
                    subject=event.pod_key,
                    detail=f"rule '{event.rule}'; queue depth {MAX_QUEUE_DEPTH} exhausted",
                    error="acquisition not attempted: collector saturated",
                    trigger_reference=decision.trigger_reference,
                )
            except Exception:  # noqa: BLE001
                log.exception("could not record dropped trigger")
            return jsonify({"status": "overloaded", "trigger_reference": decision.trigger_reference}), 503

        return jsonify({
            "status": "accepted",
            "trigger_reference": decision.trigger_reference,
            "queue_depth": work.qsize(),
        }), 202

    @app.get("/healthz")
    def healthz() -> Response:
        return jsonify({"status": "ok", "started_at": started_at, "version": _version()})

    @app.get("/readyz")
    def readyz() -> Response | tuple[Response, int]:
        # Not ready without a Kubernetes connection: a collector that cannot
        # reach the API server cannot acquire anything and should be taken out of
        # service rather than silently accepting triggers it will drop.
        if orch.kube is None:
            return jsonify({"status": "not-ready", "reason": orch.kube_error}), 503
        if work.qsize() >= MAX_QUEUE_DEPTH:
            return jsonify({"status": "not-ready", "reason": "acquisition queue saturated"}), 503
        return jsonify({"status": "ready", "queue_depth": work.qsize()})

    @app.get("/metrics")
    def metrics() -> Response:
        """Prometheus-style text exposition plus the JSON snapshot."""
        snapshot = counters.snapshot()
        lines = [
            "# HELP k8sfact_triggers_received Falco alerts received",
            "# TYPE k8sfact_triggers_received counter",
            f"k8sfact_triggers_received {snapshot['triggers_received']}",
            "# HELP k8sfact_triggers_suppressed Alerts suppressed by policy",
            "# TYPE k8sfact_triggers_suppressed counter",
            f"k8sfact_triggers_suppressed {snapshot['triggers_suppressed']}",
            "# HELP k8sfact_acquisitions_completed Acquisitions sealed successfully",
            "# TYPE k8sfact_acquisitions_completed counter",
            f"k8sfact_acquisitions_completed {snapshot['acquisitions_completed']}",
            "# HELP k8sfact_acquisitions_failed Acquisitions that raised",
            "# TYPE k8sfact_acquisitions_failed counter",
            f"k8sfact_acquisitions_failed {snapshot['acquisitions_failed']}",
            "# HELP k8sfact_queue_depth Current acquisition queue depth",
            "# TYPE k8sfact_queue_depth gauge",
            f"k8sfact_queue_depth {work.qsize()}",
        ]
        if duration := snapshot.get("acquisition_duration_ms"):
            lines += [
                "# HELP k8sfact_acquisition_duration_ms Acquisition wall-clock duration",
                "# TYPE k8sfact_acquisition_duration_ms summary",
                f'k8sfact_acquisition_duration_ms{{quantile="0.5"}} {duration["p50"]}',
                f'k8sfact_acquisition_duration_ms{{quantile="0.95"}} {duration["p95"]}',
                f"k8sfact_acquisition_duration_ms_count {duration['count']}",
            ]
        return Response("\n".join(lines) + "\n", mimetype="text/plain; version=0.0.4")

    @app.get("/stats")
    def stats() -> Response:
        """JSON counters, for the experiment harness to scrape between runs."""
        return jsonify({
            "started_at": started_at,
            "version": _version(),
            "cluster_id": settings.cluster_id,
            "profile": settings.environment_profile,
            "configuration_fingerprint": settings.fingerprint(),
            "counters": counters.snapshot(),
            "queue_depth": work.qsize(),
        })

    return app


def _authenticate(settings: Settings) -> bool:
    """Constant-time comparison of the shared secret.

    The header name matches what Falcosidekick can be configured to send via
    ``customheaders``. If no secret is configured the endpoint is open, which is
    logged loudly at startup: an open trigger endpoint lets any workload in the
    cluster induce acquisitions, which is both a denial-of-service vector against
    the API server and a way of planting fabricated triggers in the evidence
    store.
    """
    expected = settings.webhook_shared_secret
    if not expected:
        return True
    presented = request.headers.get("X-K8sfact-Token", "")
    return hmac.compare_digest(presented, expected)


def _version() -> str:
    from . import __version__

    return __version__


def run(settings: Settings) -> None:
    """Run the receiver with a production WSGI server where one is available."""
    app = create_app(settings)

    if not settings.webhook_shared_secret:
        log.warning(
            "WEBHOOK_SHARED_SECRET is not set: the trigger endpoint is unauthenticated. "
            "Any workload able to reach it can induce acquisitions or plant fabricated triggers."
        )

    try:
        from waitress import serve  # type: ignore[import-not-found]

        log.info("serving on %s:%s via waitress", settings.listen_address, settings.listen_port)
        serve(app, host=settings.listen_address, port=settings.listen_port, threads=8)
    except ImportError:
        log.warning(
            "waitress not installed; falling back to the Flask development server. "
            "Acceptable for the experimental environment, not for production."
        )
        app.run(host=settings.listen_address, port=settings.listen_port, threaded=True)
