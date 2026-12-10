"""
Independent verifier.

The verifier is deliberately separable from the collector. It imports only the
integrity and custody modules, needs no Kubernetes connection, and can be run by
someone who did not operate the collector — which is the condition under which a
verification result carries any weight. A tool that can only be verified by
itself, in the environment that produced the evidence, offers an investigator
very little.

Verification answers five questions, in order of what an objection would most
likely target:

1. Does every artefact on disk still hash to the digest recorded for it?
2. Does the manifest hash to its own recorded digest?
3. Does the Merkle root recompute from the artefact digests?
4. Does each manifest chain to its predecessor?
5. Is the custody ledger internally consistent and complete?

A failure in any of these is reported with enough specificity to act on. The
verifier does not return a bare pass/fail, because "the package is invalid" is not
an actionable finding whereas "artefact pod_runtime/node_process_inventory.json.gz
is present but its digest differs from the manifest" is.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from .custody import LEDGER_FILENAME, summarise_ledger, verify_ledger
from .integrity import (
    merkle_root,
    utcnow_iso,
    verify_chain,
    verify_manifest_artefacts,
    verify_manifest_self_digest,
)
from .store import MANIFEST_FILENAME

log = logging.getLogger(__name__)


def verify_package(package_path: str | Path) -> dict:
    """Verify one evidence package."""
    package = Path(package_path)
    report: dict[str, Any] = {
        "package": str(package),
        "acquisition_id": package.name,
        "verified_at": utcnow_iso(),
        "manifest_present": False,
        "manifest_self_digest_valid": False,
        "merkle_root_valid": False,
        "artefacts_total": 0,
        "artefacts_verified": 0,
        "artefacts_missing": [],
        "artefacts_mismatched": [],
        "warnings_recorded_in_manifest": [],
        "fsr_assertions": {},
        "valid": False,
        "findings": [],
    }

    manifest_path = package / MANIFEST_FILENAME
    if not manifest_path.is_file():
        report["findings"].append(
            "No manifest present. The package is either an acquisition that was interrupted "
            "before sealing, or the manifest has been removed. Artefacts present in such a "
            "package carry no integrity attestation and should not be relied upon."
        )
        return report

    report["manifest_present"] = True
    try:
        with open(manifest_path, "r", encoding="utf-8") as handle:
            manifest = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        report["findings"].append(f"Manifest unreadable: {exc}")
        return report

    # 2. Manifest self-digest.
    report["manifest_self_digest_valid"] = verify_manifest_self_digest(manifest)
    if not report["manifest_self_digest_valid"]:
        report["findings"].append(
            "Manifest self-digest does not match its content. The manifest has been modified "
            "since sealing. Every other check in this report is therefore being performed "
            "against values that cannot themselves be trusted."
        )

    # 1. Artefact digests.
    rows = verify_manifest_artefacts(manifest, package)
    report["artefacts_total"] = len(rows)
    report["artefacts_verified"] = sum(1 for r in rows if r["match"])
    report["artefacts_missing"] = [r["relative_path"] for r in rows if not r["present"]]
    report["artefacts_mismatched"] = [
        {
            "relative_path": r["relative_path"],
            "expected": r["expected_digest"],
            "actual": r["actual_digest"],
            "size_match": r["size_match"],
            "unreadable": r.get("unreadable"),
        }
        for r in rows if r["present"] and not r["match"]
    ]

    if report["artefacts_missing"]:
        report["findings"].append(
            f"{len(report['artefacts_missing'])} artefact(s) recorded in the manifest are absent "
            "from the package. The manifest proves they existed at acquisition time, so their "
            "absence is itself evidence of subsequent removal."
        )
    if report["artefacts_mismatched"]:
        report["findings"].append(
            f"{len(report['artefacts_mismatched'])} artefact(s) do not match their recorded digest. "
            "These artefacts have been altered since acquisition and must be treated as unreliable."
        )

    # 3. Merkle root.
    recomputed = merkle_root([a["digest"] for a in manifest.get("artefacts", [])])
    report["merkle_root_recomputed"] = recomputed
    report["merkle_root_recorded"] = manifest.get("merkle_root", "")
    report["merkle_root_valid"] = recomputed == manifest.get("merkle_root", "")
    if not report["merkle_root_valid"]:
        report["findings"].append(
            "Merkle root does not recompute from the artefact digests in the manifest. "
            "Artefact entries have been added to or removed from the manifest since sealing."
        )

    report["warnings_recorded_in_manifest"] = manifest.get("warnings", [])
    report["fsr_assertions"] = manifest.get("fsr_assertions", {})
    report["chain_index"] = manifest.get("chain_index")
    report["previous_manifest_digest"] = manifest.get("previous_manifest_digest", "")

    report["valid"] = bool(
        report["manifest_self_digest_valid"]
        and report["merkle_root_valid"]
        and not report["artefacts_missing"]
        and not report["artefacts_mismatched"]
    )
    if report["valid"] and not report["findings"]:
        report["findings"].append(
            "All artefacts hash to their recorded digests, the manifest is self-consistent and "
            "the Merkle root recomputes. The package is intact as sealed."
        )
    return report


def verify_evidence_root(root_path: str | Path) -> dict:
    """Verify every package under an evidence root, plus the chain and the ledger."""
    root = Path(root_path)
    report: dict[str, Any] = {
        "evidence_root": str(root),
        "verified_at": utcnow_iso(),
        "packages": [],
        "packages_total": 0,
        "packages_valid": 0,
        "packages_invalid": 0,
        "chain": {},
        "ledger": {},
        "ledger_summary": {},
        "overall_valid": False,
        "findings": [],
    }

    if not root.is_dir():
        report["findings"].append(f"Evidence root {root} does not exist or is not a directory.")
        return report

    manifests: list[dict] = []
    for candidate in sorted(p for p in root.iterdir() if p.is_dir()):
        package_report = verify_package(candidate)
        report["packages"].append(package_report)
        report["packages_total"] += 1
        if package_report["valid"]:
            report["packages_valid"] += 1
        else:
            report["packages_invalid"] += 1

        manifest_path = candidate / MANIFEST_FILENAME
        if manifest_path.is_file():
            try:
                with open(manifest_path, "r", encoding="utf-8") as handle:
                    manifests.append(json.load(handle))
            except (OSError, json.JSONDecodeError):
                pass

    # 4. Chain across packages.
    report["chain"] = verify_chain(manifests) if manifests else {"intact": False, "note": "no manifests found"}
    if manifests and not report["chain"].get("intact"):
        detail = []
        if report["chain"].get("broken_links"):
            detail.append(f"{len(report['chain']['broken_links'])} broken link(s)")
        if report["chain"].get("index_gaps"):
            detail.append(f"{len(report['chain']['index_gaps'])} index gap(s)")
        report["findings"].append(
            "Acquisition chain is not intact: " + ", ".join(detail) + ". A broken link means a "
            "package was altered; an index gap means a package was removed or never written. "
            "Either way the sequence of acquisitions cannot be shown to be complete."
        )

    # 5. Custody ledger.
    ledger_path = root / LEDGER_FILENAME
    if ledger_path.is_file():
        report["ledger"] = verify_ledger(ledger_path)
        report["ledger_summary"] = summarise_ledger(ledger_path)
        if not report["ledger"].get("intact"):
            report["findings"].append(
                "Chain-of-custody ledger is not intact. "
                f"{len(report['ledger'].get('tampered_entries', []))} tampered entry/entries, "
                f"{len(report['ledger'].get('broken_links', []))} broken link(s), "
                f"{len(report['ledger'].get('sequence_gaps', []))} sequence gap(s)."
            )
        if missing := report["ledger_summary"].get("missing_activities"):
            report["findings"].append(
                f"Ledger records no entries for ISO/IEC 27037 activity/activities: {missing}. "
                "The custody record is incomplete with respect to the standard's handling process."
            )
    else:
        report["findings"].append(
            "No chain-of-custody ledger found at the evidence root. Without it, the handling of "
            "these packages is undocumented and the acquisitions are unattributable."
        )

    report["overall_valid"] = bool(
        report["packages_total"] > 0
        and report["packages_invalid"] == 0
        and report["chain"].get("intact")
        and report["ledger"].get("intact")
    )
    if report["overall_valid"]:
        report["findings"].insert(
            0,
            f"All {report['packages_total']} package(s) intact, acquisition chain unbroken, "
            "custody ledger consistent and complete.",
        )
    return report


def format_report(report: dict, *, verbose: bool = False) -> str:
    """Render a verification report for a terminal."""
    lines: list[str] = []
    is_root = "evidence_root" in report

    if is_root:
        lines.append("=" * 78)
        lines.append("K8s-FACT EVIDENCE VERIFICATION REPORT")
        lines.append("=" * 78)
        lines.append(f"Evidence root : {report['evidence_root']}")
        lines.append(f"Verified at   : {report['verified_at']}")
        lines.append("")
        lines.append(f"Packages      : {report['packages_total']} "
                     f"({report['packages_valid']} intact, {report['packages_invalid']} failed)")
        chain = report.get("chain", {})
        lines.append(f"Chain         : {'INTACT' if chain.get('intact') else 'BROKEN'} "
                     f"({chain.get('links_checked', 0)} link(s) checked)")
        ledger = report.get("ledger", {})
        lines.append(f"Custody       : {'INTACT' if ledger.get('intact') else 'BROKEN'} "
                     f"({ledger.get('entries', 0)} entry/entries)")
        summary = report.get("ledger_summary", {})
        if summary.get("by_activity"):
            lines.append(f"Activities    : {summary['by_activity']}")
        if summary.get("by_outcome"):
            lines.append(f"Outcomes      : {summary['by_outcome']}")
        lines.append("")
        lines.append(f"VERDICT       : {'PASS' if report['overall_valid'] else 'FAIL'}")
        lines.append("")
        lines.append("Findings:")
        for finding in report["findings"]:
            lines.append(f"  - {finding}")

        if verbose or report["packages_invalid"]:
            lines.append("")
            lines.append("-" * 78)
            lines.append("Per-package detail")
            lines.append("-" * 78)
            for pkg in report["packages"]:
                if not verbose and pkg["valid"]:
                    continue
                lines.append("")
                lines.append(format_report(pkg, verbose=verbose))
        return "\n".join(lines)

    # Single package.
    lines.append(f"Package : {report['acquisition_id']}")
    lines.append(f"  manifest present      : {report['manifest_present']}")
    lines.append(f"  manifest self-digest  : {'valid' if report['manifest_self_digest_valid'] else 'INVALID'}")
    lines.append(f"  merkle root           : {'valid' if report['merkle_root_valid'] else 'INVALID'}")
    lines.append(f"  artefacts             : {report['artefacts_verified']}/{report['artefacts_total']} verified")
    if report["artefacts_missing"]:
        lines.append(f"  MISSING               : {report['artefacts_missing']}")
    if report["artefacts_mismatched"]:
        for bad in report["artefacts_mismatched"]:
            lines.append(f"  MISMATCH              : {bad['relative_path']}")
            lines.append(f"      expected {bad['expected']}")
            lines.append(f"      actual   {bad['actual']}")
    if report.get("fsr_assertions"):
        met = [k for k, v in report["fsr_assertions"].items() if v]
        unmet = [k for k, v in report["fsr_assertions"].items() if not v]
        lines.append(f"  FSR asserted met      : {', '.join(sorted(met)) or 'none'}")
        if unmet:
            lines.append(f"  FSR asserted NOT met  : {', '.join(sorted(unmet))}")
    if verbose and report.get("warnings_recorded_in_manifest"):
        lines.append("  Warnings recorded at acquisition time:")
        for warning in report["warnings_recorded_in_manifest"]:
            lines.append(f"    - {warning}")
    lines.append(f"  VERDICT               : {'PASS' if report['valid'] else 'FAIL'}")
    for finding in report["findings"]:
        lines.append(f"  * {finding}")
    return "\n".join(lines)
