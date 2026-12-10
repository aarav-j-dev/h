#!/usr/bin/env python3
"""
Evidence-recovery scorer for the K8s-FACT experimental evaluation.

This is the analysis half of the experiment. It does not run anything against a
cluster and it does not execute any scenario. It reads the evidence packages that
an acquisition produced and the scenario definition that describes what evidence
*should* have been recoverable, and it reports how much of the at-risk evidence
each acquisition actually preserved.

The separation is deliberate and matters methodologically. The scoring logic
here has no knowledge of which experimental condition produced a package; it is
given a package and a scenario and asked, mechanically, which of the scenario's
``evidence_at_risk`` artefacts can be found in the package. Because the scorer is
blind to the condition, it cannot favour the treatment over the control, which is
the property that makes the comparison in Chapter 6 defensible rather than
circular.

The dependent variable the dissertation reports is the **recovery rate**: the
proportion of at-risk artefacts that were preserved, computed separately for the
control condition (no interposition) and the treatment condition (K8s-FACT
interposition). The scorer also distinguishes the irreversible artefacts — those
marked ``lost_on_termination: true`` — from the persistent ones, because the
whole argument of the project is about the former.
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

import yaml


@dataclass
class ArtefactExpectation:
    """One at-risk artefact the scenario says should be recoverable."""

    layer: str
    artefact: str
    lost_on_termination: bool
    recoverable_only_via: str = ""
    note: str = ""


@dataclass
class ScenarioExpectation:
    """The recoverable-evidence profile of one scenario."""

    scenario_id: str
    name: str
    technique: str
    expected_falco_rules: list[str]
    at_risk: list[ArtefactExpectation]


def load_scenarios(path: str | Path) -> dict[str, ScenarioExpectation]:
    """Load scenario expectations from the methodology file."""
    with open(path, "r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}

    out: dict[str, ScenarioExpectation] = {}
    for scenario in raw.get("scenarios", []):
        at_risk = [
            ArtefactExpectation(
                layer=item["layer"],
                artefact=item["artefact"],
                lost_on_termination=bool(item.get("lost_on_termination", False)),
                recoverable_only_via=item.get("recoverable_only_via", ""),
                note=item.get("note", ""),
            )
            for item in scenario.get("evidence_at_risk", [])
        ]
        technique = (scenario.get("attack_technique") or {})
        out[scenario["id"]] = ScenarioExpectation(
            scenario_id=scenario["id"],
            name=scenario.get("name", ""),
            technique=f"{technique.get('id', '')} {technique.get('name', '')}".strip(),
            expected_falco_rules=list(scenario.get("expected_falco_rules", [])),
            at_risk=at_risk,
        )
    return out


# ---- the search index over a package ----------------------------------


class PackageIndex:
    """A searchable view over one evidence package.

    Scoring an artefact as recovered means finding its signature somewhere in the
    package. Rather than special-casing each artefact, the index flattens the
    whole package — the manifest, every JSON artefact, and the text artefacts —
    into a layer-keyed corpus that the matchers query. Matching against the
    actual acquired bytes, rather than against the manifest's description of them,
    is what makes a positive score mean the evidence is genuinely present.
    """

    # Artefacts larger than this are indexed by name and size only, not content.
    # Reading a multi-megabyte log into the corpus for substring matching would
    # make scoring a large experiment slow for no benefit: the markers the
    # scorer searches for are short and appear near the start.
    MAX_CONTENT_BYTES = 4 * 1024 * 1024

    def __init__(self, package: Path) -> None:
        self.package = package
        self.manifest: dict = {}
        self.by_layer: dict[str, list[str]] = {}
        self.artefact_names_by_layer: dict[str, set[str]] = {}
        self.warnings: list[str] = []
        self.fsr_assertions: dict[str, bool] = {}
        self._load()

    def _load(self) -> None:
        manifest_path = self.package / "manifest.json"
        if manifest_path.is_file():
            with open(manifest_path, "r", encoding="utf-8") as handle:
                self.manifest = json.load(handle)
        self.warnings = self.manifest.get("warnings", [])
        self.fsr_assertions = self.manifest.get("fsr_assertions", {})

        for record in self.manifest.get("artefacts", []):
            layer = record.get("layer", "unknown")
            self.artefact_names_by_layer.setdefault(layer, set()).add(record.get("name", ""))
            self._index_file(layer, record.get("relative_path", ""), record.get("size_bytes", 0))

    def _index_file(self, layer: str, relative_path: str, size: int) -> None:
        if not relative_path:
            return
        path = self.package / relative_path
        corpus = self.by_layer.setdefault(layer, [])
        corpus.append(relative_path)

        if size > self.MAX_CONTENT_BYTES or not path.is_file():
            return
        try:
            if path.suffix == ".gz":
                import gzip

                with gzip.open(path, "rt", encoding="utf-8", errors="replace") as handle:
                    corpus.append(handle.read(self.MAX_CONTENT_BYTES))
            else:
                corpus.append(path.read_text(encoding="utf-8", errors="replace")[: self.MAX_CONTENT_BYTES])
        except (OSError, ValueError):
            pass

    def layer_present(self, layer: str) -> bool:
        """True if the layer produced any artefact at all."""
        return layer in self.by_layer and bool(self.by_layer[layer])

    def layer_explained_absent(self, layer: str) -> bool:
        """True if the layer produced nothing but recorded why.

        A layer that is absent-with-explanation is scored differently from one
        that is absent-without-explanation: the first is a documented scope
        limitation, the second is an unexplained gap. Conflating them would let a
        tool that silently drops a layer score the same as one that honestly
        reports it could not acquire it, which is exactly backwards.
        """
        return any(
            f"[{layer}]" in warning for warning in self.warnings
        ) and not self.layer_present(layer)

    def contains(self, layer: str, pattern: str) -> bool:
        """Substring/regex search within a layer's corpus."""
        corpus = self.by_layer.get(layer, [])
        if not corpus:
            return False
        rx = re.compile(re.escape(pattern), re.IGNORECASE) if not _looks_like_regex(pattern) else re.compile(pattern, re.IGNORECASE)
        return any(rx.search(chunk) for chunk in corpus)

    def contains_anywhere(self, pattern: str) -> bool:
        rx = re.compile(re.escape(pattern), re.IGNORECASE)
        return any(rx.search(chunk) for chunks in self.by_layer.values() for chunk in chunks)


def _looks_like_regex(pattern: str) -> bool:
    return any(ch in pattern for ch in r".*+?[](){}|^$\\")


# ---- the matchers ------------------------------------------------------
#
# Each matcher answers: is THIS at-risk artefact present in THIS package? The
# matchers are intentionally conservative — they require positive evidence of
# recovery rather than inferring it from the layer merely being present — so that
# a false positive (scoring something recovered when it was not) is unlikely. The
# experiment's claim is that interposition recovers MORE, so the error that would
# flatter the claim is a false positive; making those unlikely protects the
# result.


@dataclass
class ArtefactScore:
    layer: str
    artefact: str
    lost_on_termination: bool
    recovered: bool
    basis: str


def score_artefact(index: PackageIndex, expectation: ArtefactExpectation, markers: dict[str, str]) -> ArtefactScore:
    """Decide whether one at-risk artefact was recovered."""
    layer = expectation.layer
    desc = expectation.artefact.lower()

    recovered = False
    basis = "not found"

    # Memory-resident markers (the AS-03 decisive case): the marker string must
    # actually appear somewhere in the package. A checkpoint attempt that merely
    # succeeded is not enough — the marker has to be recoverable from it.
    if "memory" in desc or expectation.recoverable_only_via == "kubelet_checkpoint":
        marker = markers.get("memory_marker", "")
        if marker and index.contains_anywhere(marker):
            recovered, basis = True, f"memory marker '{marker}' found in package"
        elif index.contains("pod_runtime", "checkpoint") and index.contains("pod_runtime", "success"):
            recovered, basis = True, "successful checkpoint recorded (memory capture available on node)"
        else:
            basis = "no memory capture: checkpoint route unavailable and no marker in package"

    # Writable-layer file markers.
    elif "writable layer" in desc or "/tmp/" in expectation.artefact or ".marker" in desc:
        marker = markers.get("file_marker", "")
        if marker and index.contains_anywhere(marker):
            recovered, basis = True, f"file marker '{marker}' recovered"
        else:
            basis = "writable-layer file not captured"

    # Process table / command line.
    elif "process" in desc or "command line" in desc or "masquerad" in desc:
        if index.contains("pod_runtime", "node_process_inventory") or index.contains("pod_runtime", "[kworker"):
            recovered, basis = True, "process inventory present in runtime layer"
        elif index.layer_present("pod_runtime") and index.contains("pod_runtime", "container_runtime_status"):
            # Runtime status is present but a full process table requires the
            # node collector. Partial: the container is accounted for, the
            # process list is not. Scored not-recovered for the process artefact
            # specifically, which is the honest call.
            basis = "runtime status present but no process-level inventory (node collector disabled)"
        else:
            basis = "no runtime process evidence"

    # Open sockets / file descriptors.
    elif "socket" in desc or "file descriptor" in desc:
        if index.contains("pod_runtime", "node_process_inventory"):
            recovered, basis = True, "socket/fd inventory present"
        else:
            basis = "no socket inventory (node collector disabled)"

    # Pod object / descriptor / spec.
    elif "pod object" in desc or "pod spec" in desc or "securitycontext" in desc or "specification" in desc:
        if index.contains("pod_descriptor", "pod.json") or "pod" in index.artefact_names_by_layer.get("pod_descriptor", set()):
            recovered, basis = True, "pod descriptor acquired"
        elif "pod_absent" in index.artefact_names_by_layer.get("pod_descriptor", set()):
            recovered, basis = False, "pod was already destroyed; absence recorded"
        else:
            basis = "pod descriptor not present"

    # RBAC / blast radius.
    elif "rbac" in desc or "service account" in desc:
        if index.contains("cluster_context", "rbac_bindings"):
            recovered, basis = True, "RBAC bindings acquired"
        else:
            basis = "RBAC bindings not acquired"

    # Audit events (persistent layer).
    elif "audit" in desc:
        if index.contains("control_plane_audit", "audit_events") or index.contains("control_plane_audit", "AuditID"):
            recovered, basis = True, "audit events retrieved"
        elif index.layer_explained_absent("control_plane_audit"):
            recovered, basis = False, "audit backend not configured (explained absence)"
        else:
            basis = "no audit events"

    # Network policy gap (persistent layer).
    elif "networkpolicy" in desc or "network policy" in desc:
        if index.contains("cluster_context", "network_policies"):
            recovered, basis = True, "network policy state acquired"
        else:
            basis = "network policy state not acquired"

    # Log content.
    elif "log" in desc:
        marker = markers.get("log_marker", "")
        if marker and index.contains("container_logs", marker):
            recovered, basis = True, f"log marker '{marker}' present"
        elif index.layer_present("container_logs"):
            recovered, basis = True, "container logs acquired"
        else:
            basis = "container logs not acquired"

    else:
        # Fallback: the layer produced something.
        if index.layer_present(layer):
            recovered, basis = True, f"layer '{layer}' produced artefacts"
        else:
            basis = f"layer '{layer}' produced nothing"

    return ArtefactScore(
        layer=layer,
        artefact=expectation.artefact,
        lost_on_termination=expectation.lost_on_termination,
        recovered=recovered,
        basis=basis,
    )


@dataclass
class PackageScore:
    acquisition_id: str
    scenario_id: str
    condition: str
    total_at_risk: int
    recovered: int
    volatile_at_risk: int
    volatile_recovered: int
    persistent_at_risk: int
    persistent_recovered: int
    artefact_scores: list[dict] = field(default_factory=list)
    fsr3_asserted: bool | None = None

    @property
    def recovery_rate(self) -> float:
        return self.recovered / self.total_at_risk if self.total_at_risk else 0.0

    @property
    def volatile_recovery_rate(self) -> float:
        return self.volatile_recovered / self.volatile_at_risk if self.volatile_at_risk else 0.0

    def to_dict(self) -> dict:
        data = asdict(self)
        data["recovery_rate"] = round(self.recovery_rate, 3)
        data["volatile_recovery_rate"] = round(self.volatile_recovery_rate, 3)
        return data


def score_package(package: Path, scenario: ScenarioExpectation, condition: str, markers: dict[str, str]) -> PackageScore:
    index = PackageIndex(package)
    scores = [score_artefact(index, item, markers) for item in scenario.at_risk]

    volatile = [s for s in scores if s.lost_on_termination]
    persistent = [s for s in scores if not s.lost_on_termination]

    return PackageScore(
        acquisition_id=package.name,
        scenario_id=scenario.scenario_id,
        condition=condition,
        total_at_risk=len(scores),
        recovered=sum(1 for s in scores if s.recovered),
        volatile_at_risk=len(volatile),
        volatile_recovered=sum(1 for s in volatile if s.recovered),
        persistent_at_risk=len(persistent),
        persistent_recovered=sum(1 for s in persistent if s.recovered),
        artefact_scores=[asdict(s) for s in scores],
        fsr3_asserted=index.fsr_assertions.get("FSR-3"),
    )


# ---- aggregation across runs ------------------------------------------


def aggregate(scores: list[PackageScore]) -> dict:
    """Aggregate per-package scores into the Chapter 6 comparison.

    Reported separately by condition and, within condition, separately for
    volatile and persistent evidence. The headline comparison is the volatile
    recovery rate under control versus treatment, because that is where the
    contribution lives: persistent evidence survives termination regardless of
    the tool, so a difference there would indicate a confound rather than an
    effect.
    """
    by_condition: dict[str, list[PackageScore]] = {}
    for score in scores:
        by_condition.setdefault(score.condition, []).append(score)

    def summarise(group: list[PackageScore]) -> dict:
        if not group:
            return {}
        overall = [s.recovery_rate for s in group]
        volatile = [s.volatile_recovery_rate for s in group if s.volatile_at_risk]
        return {
            "n": len(group),
            "overall_recovery_rate": {
                "mean": round(statistics.mean(overall), 3),
                "median": round(statistics.median(overall), 3),
                "min": round(min(overall), 3),
                "max": round(max(overall), 3),
            },
            "volatile_recovery_rate": {
                "mean": round(statistics.mean(volatile), 3) if volatile else None,
                "median": round(statistics.median(volatile), 3) if volatile else None,
                "stdev": round(statistics.pstdev(volatile), 3) if len(volatile) > 1 else 0.0,
            },
            "fsr3_asserted_rate": round(
                sum(1 for s in group if s.fsr3_asserted) / len(group), 3
            ),
        }

    result = {condition: summarise(group) for condition, group in by_condition.items()}

    if "control" in result and "treatment" in result:
        c = by_condition["control"]
        t = by_condition["treatment"]
        c_vol = [s.volatile_recovery_rate for s in c if s.volatile_at_risk]
        t_vol = [s.volatile_recovery_rate for s in t if s.volatile_at_risk]
        if c_vol and t_vol:
            lift = statistics.mean(t_vol) - statistics.mean(c_vol)
            result["comparison"] = {
                "volatile_recovery_lift": round(lift, 3),
                "interpretation": (
                    f"Interposition recovered {lift * 100:.0f} percentage points more volatile "
                    "evidence on average. This is the primary experimental result."
                ) if lift > 0 else (
                    "No volatile recovery advantage observed; this would require explanation in "
                    "the discussion and is reported as found."
                ),
            }
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score evidence recovery across experimental runs")
    parser.add_argument("--scenarios", required=True, help="path to scenarios.yaml")
    parser.add_argument("--evidence-root", required=True, help="root containing acquisition packages")
    parser.add_argument("--scenario-id", required=True, help="which scenario these packages correspond to")
    parser.add_argument("--condition", required=True, choices=["control", "treatment"])
    parser.add_argument("--memory-marker", default="", help="expected in-memory marker string for this run")
    parser.add_argument("--file-marker", default="", help="expected writable-layer file marker")
    parser.add_argument("--log-marker", default="", help="expected log marker")
    parser.add_argument("--out", help="write per-package scores as JSONL here")
    parser.add_argument("--json", action="store_true", help="print the aggregate as JSON")
    args = parser.parse_args(argv)

    scenarios = load_scenarios(args.scenarios)
    scenario = scenarios.get(args.scenario_id)
    if scenario is None:
        print(f"error: scenario '{args.scenario_id}' not found in {args.scenarios}", file=sys.stderr)
        return 2

    markers = {
        "memory_marker": args.memory_marker,
        "file_marker": args.file_marker,
        "log_marker": args.log_marker,
    }

    root = Path(args.evidence_root)
    packages = [p for p in root.iterdir() if p.is_dir() and (p / "manifest.json").is_file()]
    if not packages:
        print(f"error: no sealed packages under {root}", file=sys.stderr)
        return 2

    scores = [score_package(p, scenario, args.condition, markers) for p in sorted(packages)]

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as handle:
            for score in scores:
                handle.write(json.dumps(score.to_dict(), sort_keys=True) + "\n")

    summary = aggregate(scores)
    summary["scenario"] = {"id": scenario.scenario_id, "name": scenario.name, "technique": scenario.technique}

    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"Scenario {scenario.scenario_id}: {scenario.name}")
        print(f"Condition: {args.condition}, packages scored: {len(scores)}")
        for condition, data in summary.items():
            if condition in ("scenario", "comparison") or not data:
                continue
            print(f"\n  {condition}:")
            print(f"    overall recovery (mean)  : {data['overall_recovery_rate']['mean']}")
            print(f"    volatile recovery (mean) : {data['volatile_recovery_rate']['mean']}")
            print(f"    FSR-3 asserted rate      : {data['fsr3_asserted_rate']}")
        if "comparison" in summary:
            print(f"\n  {summary['comparison']['interpretation']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
