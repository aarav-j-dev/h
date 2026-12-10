"""
Command-line interface for K8s-FACT.

    k8sfact serve                      run the webhook receiver (the normal mode)
    k8sfact acquire --namespace --pod   acquire on demand, without a Falco trigger
    k8sfact verify [path]               verify a package or a whole evidence root
    k8sfact evaluate <assessments.yaml> render the comparative matrix
    k8sfact summarise [root]            aggregate FSR assertions across runs
    k8sfact sweep                       release orphaned finalizers and exit
    k8sfact config                      print the effective configuration

``acquire`` exists for two reasons beyond convenience. It lets an investigator
preserve a pod they have identified by other means, and it makes the acquisition
path testable without standing up Falco, which matters for the repeatability
argument: the acquisition logic can be exercised deterministically rather than
only in response to a probabilistic detection.
"""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
from pathlib import Path

from . import __version__
from .config import Settings
from .integrity import utcnow_iso


def configure_logging(level: str) -> None:
    """Structured-ish logging to stderr.

    Logs go to stderr so that stdout remains clean for machine-readable output;
    ``k8sfact verify --json | jq`` has to work.
    """
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
        stream=sys.stderr,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="k8sfact",
        description=(
            "K8s-FACT — forensically sound evidence acquisition for containerised "
            "cloud environments."
        ),
        epilog=(
            "MSc Computer Forensics and Cyber Security dissertation artefact, "
            "University of Greenwich."
        ),
    )
    parser.add_argument("--version", action="version", version=f"k8sfact {__version__}")
    parser.add_argument("--config", help="path to config.yaml (default /etc/k8sfact/config.yaml)")
    parser.add_argument("--log-level", default=None, help="DEBUG, INFO, WARNING, ERROR")

    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the webhook receiver and acquisition engine")
    serve.add_argument("--port", type=int, default=None)
    serve.add_argument("--address", default=None)

    acquire = sub.add_parser("acquire", help="acquire a named pod immediately")
    acquire.add_argument("--namespace", required=True)
    acquire.add_argument("--pod", required=True)
    acquire.add_argument("--reason", default="manual acquisition requested by the investigator")
    acquire.add_argument("--json", action="store_true", help="print the sealed manifest as JSON")

    verify = sub.add_parser("verify", help="verify evidence integrity and chain of custody")
    verify.add_argument("path", nargs="?", default=None,
                        help="evidence root or a single package (default: configured root)")
    verify.add_argument("--json", action="store_true")
    verify.add_argument("--verbose", "-v", action="store_true")
    verify.add_argument("--fail-on-invalid", action="store_true",
                        help="exit non-zero if verification fails (for CI)")

    evaluate = sub.add_parser("evaluate", help="render the comparative forensic soundness matrix")
    evaluate.add_argument("assessments", help="path to the YAML assessment file")
    evaluate.add_argument("--csv", help="also write long-format CSV here")
    evaluate.add_argument("--json", help="also write the full assessment JSON here")
    evaluate.add_argument("--findings", action="store_true", help="print generated narrative findings")

    summarise = sub.add_parser("summarise", help="aggregate FSR assertions across acquisitions")
    summarise.add_argument("path", nargs="?", default=None)
    summarise.add_argument("--json", action="store_true")

    sub.add_parser("sweep", help="release orphaned evidence-preservation finalizers and exit")
    config_cmd = sub.add_parser("config", help="print the effective configuration")
    config_cmd.add_argument("--fingerprint-only", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = Settings.load(args.config)
    configure_logging(args.log_level or settings.log_level)
    log = logging.getLogger("k8sfact.cli")

    if args.command == "config":
        if args.fingerprint_only:
            print(settings.fingerprint())
        else:
            print(settings.describe())
            print(f"\n# configuration fingerprint: {settings.fingerprint()}")
        return 0

    if args.command == "verify":
        from .verify import format_report, verify_evidence_root, verify_package

        target = Path(args.path) if args.path else Path(settings.store.local_root)
        if not target.exists():
            print(f"error: {target} does not exist", file=sys.stderr)
            return 2

        is_package = (target / "manifest.json").is_file()
        report = verify_package(target) if is_package else verify_evidence_root(target)

        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(format_report(report, verbose=args.verbose))

        valid = report.get("valid", report.get("overall_valid", False))
        return 1 if (args.fail_on_invalid and not valid) else 0

    if args.command == "evaluate":
        from .evaluation import load_assessments

        try:
            evaluation = load_assessments(args.assessments)
        except (OSError, ValueError, KeyError) as exc:
            print(f"error: could not load assessments: {exc}", file=sys.stderr)
            return 2

        print(evaluation.markdown_matrix())
        if args.findings:
            print("\n## Generated findings\n")
            for finding in evaluation.narrative_findings():
                print(f"- {finding}")
        if args.csv:
            path = evaluation.write_csv(args.csv)
            print(f"\n# CSV written to {path}", file=sys.stderr)
        if args.json:
            path = evaluation.write_json(args.json)
            print(f"# JSON written to {path}", file=sys.stderr)
        return 0

    if args.command == "summarise":
        from .evaluation import summarise_acquisition_runs

        root = args.path or settings.store.local_root
        summary = summarise_acquisition_runs(root)
        if args.json:
            print(json.dumps(summary, indent=2, sort_keys=True))
        else:
            print(f"Acquisitions sealed: {summary.get('acquisitions', 0)}")
            for fsr, rates in (summary.get("fsr_assertion_rates") or {}).items():
                pct = rates.get("met_percentage")
                if pct is not None:
                    print(f"  {fsr}: asserted met in {rates['met']}/{rates['met'] + rates['unmet']} ({pct}%)")
            if stats := summary.get("artefacts_per_acquisition"):
                print(f"Artefacts per acquisition: median {stats['median']}, mean {stats['mean']}, max {stats['max']}")
            if note := summary.get("note"):
                print(f"\nNote: {note}")
        return 0

    # Commands below need a cluster connection.
    from .orchestrator import AcquisitionOrchestrator

    if args.command == "sweep":
        orch = AcquisitionOrchestrator(settings)
        if orch.interposer is None:
            print(f"error: no Kubernetes connection: {orch.kube_error}", file=sys.stderr)
            return 2
        released = orch.interposer.sweep_orphans()
        print(json.dumps({"released": released, "count": len(released)}, indent=2))
        return 0

    if args.command == "acquire":
        from .triggers import TriggerDecision, TriggerEvent

        orch = AcquisitionOrchestrator(settings)
        if orch.kube is None:
            print(f"error: no Kubernetes connection: {orch.kube_error}", file=sys.stderr)
            return 2

        # A synthetic trigger, labelled as such. It must be distinguishable in the
        # evidence from a genuine detection: an investigator reading the package
        # later needs to know whether acquisition was prompted by a detection or
        # by a human decision, because the two carry different weight.
        event = TriggerEvent(
            rule="Manual acquisition (no automated detection)",
            priority="Notice",
            message=args.reason,
            event_time=utcnow_iso(),
            received_time=utcnow_iso(),
            pod_name=args.pod,
            namespace=args.namespace,
            source="k8sfact-cli",
            raw={"synthetic": True, "operator_reason": args.reason},
        )
        decision = TriggerDecision(
            acquire=True,
            reason=f"manual acquisition authorised at the command line: {args.reason}",
            rule=event.rule,
            priority=event.priority,
            pod_key=event.pod_key,
            trigger_reference=event.reference(),
            policy_fingerprint=settings.fingerprint(),
        )

        orch.start()
        try:
            manifest = orch.acquire(event, decision)
        finally:
            orch.shutdown()

        if args.json:
            print(json.dumps(manifest, indent=2, sort_keys=True))
        else:
            print(f"acquisition_id : {manifest['acquisition_id']}")
            print(f"artefacts      : {len(manifest['artefacts'])}")
            print(f"merkle_root    : {manifest['merkle_root']}")
            print(f"manifest_digest: {manifest['manifest_digest']}")
            print(f"chain_index    : {manifest['chain_index']}")
            unmet = [k for k, v in (manifest.get("fsr_assertions") or {}).items() if not v]
            if unmet:
                print(f"FSR not met    : {', '.join(sorted(unmet))}")
            if manifest.get("warnings"):
                print(f"warnings       : {len(manifest['warnings'])}")
                for warning in manifest["warnings"]:
                    print(f"  - {warning}")
            print(f"\nVerify with: k8sfact verify {settings.store.local_root}/{manifest['acquisition_id']}")
        return 0

    if args.command == "serve":
        from .server import run

        if args.port:
            settings.listen_port = args.port
        if args.address:
            settings.listen_address = args.address

        log.info("K8s-FACT %s starting (profile=%s, cluster=%s)",
                 __version__, settings.environment_profile, settings.cluster_id)
        log.info("configuration fingerprint: %s", settings.fingerprint())
        log.info("evidence root: %s", settings.store.local_root)
        log.info("termination mode: %s", settings.termination.mode)

        orchestrator_ref: list = []

        def handle_signal(signum: int, _frame: object) -> None:
            # Release every hold before exiting. Without this, a rolling update of
            # the collector would leave held pods undeletable.
            log.info("signal %s received; releasing holds and shutting down", signum)
            for orch in orchestrator_ref:
                try:
                    orch.shutdown()
                except Exception:  # noqa: BLE001
                    log.exception("error during shutdown")
            sys.exit(0)

        signal.signal(signal.SIGTERM, handle_signal)
        signal.signal(signal.SIGINT, handle_signal)

        from .orchestrator import AcquisitionOrchestrator as Orch
        from .server import create_app

        orch = Orch(settings)
        orchestrator_ref.append(orch)
        app = create_app(settings, orch)

        if not settings.webhook_shared_secret:
            log.warning(
                "no webhook shared secret configured: the /falco endpoint is unauthenticated"
            )
        try:
            from waitress import serve as waitress_serve  # type: ignore[import-not-found]

            waitress_serve(app, host=settings.listen_address, port=settings.listen_port, threads=8)
        except ImportError:
            log.warning("waitress unavailable; using the Flask development server")
            app.run(host=settings.listen_address, port=settings.listen_port, threaded=True)
        return 0

    return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
