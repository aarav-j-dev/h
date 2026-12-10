"""
Forensic soundness scoring: the comparative evaluation instrument.

Chapter 4 of the dissertation evaluates existing container forensics tooling, and
Chapter 6 compares K8s-FACT against it. A comparison of that kind is only
defensible if the criteria are fixed in advance, applied identically to every
tool including the author's own, and scored against stated evidence rather than
impression. This module is that instrument.

Each Forensic Soundness Requirement is scored 0-3:

    0  Absent          — the capability does not exist
    1  Partial         — exists but with material gaps or manual steps
    2  Substantial     — exists and is largely automatic, with known limitations
    3  Complete        — exists, automatic, and verifiable by a third party

The scale is deliberately short. A ten-point scale invites false precision in
what is ultimately a reasoned judgement, and would make inter-rater agreement
harder to claim. Each score must be accompanied by a justification string; the
scorer refuses a score without one, because an unjustified score is an opinion
presented as a measurement.

Derivation of the requirements. FSR-4, FSR-5 and FSR-7 operationalise
McKemmish's (2008) criteria of meaning preservation, error identification and
transparency. FSR-1 and FSR-2 operationalise the completeness and volatility
concerns of ISO/IEC 27037:2012 Clause 6.8. FSR-3 is derived from the specific
failure mode documented by Schmid et al. (2025) and Stoyanov et al. (2026), in
which ephemeral container state is destroyed before acquisition. FSR-6 follows
ISO/IEC 27037:2012 Clause 7. FSR-9 reflects the live-system constraint that
Ottmann et al. (2022) formalise for memory acquisition. FSR-8 and FSR-10 reflect
the auditability and justifiability requirements that distinguish an
investigative record from an operational log.
"""

from __future__ import annotations

import csv
import json
import statistics
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable

from . import FSR_CATALOGUE

SCORE_LABELS = {0: "Absent", 1: "Partial", 2: "Substantial", 3: "Complete"}
MAX_SCORE = 3
FSR_IDS = tuple(FSR_CATALOGUE.keys())

# Weighting. Not all requirements bear equally on whether evidence survives at
# all. FSR-3 (pre-termination capture) and FSR-4 (integrity at source) are
# weighted highest because a failure in either is unrecoverable: evidence not
# captured before destruction cannot be captured later, and an artefact whose
# integrity was never established at the point of collection cannot have it
# established retrospectively. The remaining requirements, while necessary, admit
# remediation — a thin custody record can be supplemented by investigator notes.
#
# The weights are a stated analytical choice, not a finding. Chapter 6 reports
# both the weighted and the unweighted totals so that a reader who disagrees with
# the weighting can read the comparison without it.
DEFAULT_WEIGHTS = {
    "FSR-1": 1.0,
    "FSR-2": 1.0,
    "FSR-3": 1.5,
    "FSR-4": 1.5,
    "FSR-5": 1.25,
    "FSR-6": 1.25,
    "FSR-7": 1.0,
    "FSR-8": 1.0,
    "FSR-9": 0.75,
    "FSR-10": 1.0,
}


@dataclass
class CriterionScore:
    """One requirement scored for one tool."""

    fsr_id: str
    score: int
    justification: str
    evidence_reference: str = ""

    def __post_init__(self) -> None:
        if self.fsr_id not in FSR_CATALOGUE:
            raise ValueError(f"unknown requirement '{self.fsr_id}'")
        if not isinstance(self.score, int) or not 0 <= self.score <= MAX_SCORE:
            raise ValueError(f"score for {self.fsr_id} must be an integer 0-{MAX_SCORE}, got {self.score!r}")
        if not self.justification or len(self.justification.strip()) < 20:
            # Enforced rather than advised. A one-word justification would make
            # the instrument unauditable, which defeats its purpose.
            raise ValueError(
                f"{self.fsr_id} requires a substantive justification of at least 20 characters; "
                "an unjustified score is not a measurement"
            )

    @property
    def label(self) -> str:
        return SCORE_LABELS[self.score]

    def to_dict(self) -> dict:
        return {**asdict(self), "label": self.label, "requirement": FSR_CATALOGUE[self.fsr_id]}


@dataclass
class ToolAssessment:
    """A complete assessment of one tool against all requirements."""

    tool_name: str
    tool_version: str
    assessed_by: str
    assessment_date: str
    scope_note: str = ""
    scores: dict[str, CriterionScore] = field(default_factory=dict)

    def score(self, fsr_id: str, score: int, justification: str, evidence_reference: str = "") -> None:
        self.scores[fsr_id] = CriterionScore(
            fsr_id=fsr_id, score=score, justification=justification, evidence_reference=evidence_reference
        )

    @property
    def complete(self) -> bool:
        return set(self.scores) == set(FSR_IDS)

    @property
    def missing(self) -> list[str]:
        return sorted(set(FSR_IDS) - set(self.scores))

    def raw_total(self) -> int:
        return sum(s.score for s in self.scores.values())

    def raw_percentage(self) -> float:
        if not self.scores:
            return 0.0
        return 100.0 * self.raw_total() / (MAX_SCORE * len(self.scores))

    def weighted_total(self, weights: dict[str, float] | None = None) -> float:
        w = weights or DEFAULT_WEIGHTS
        return sum(s.score * w.get(s.fsr_id, 1.0) for s in self.scores.values())

    def weighted_percentage(self, weights: dict[str, float] | None = None) -> float:
        w = weights or DEFAULT_WEIGHTS
        ceiling = sum(MAX_SCORE * w.get(fsr, 1.0) for fsr in self.scores)
        return 100.0 * self.weighted_total(w) / ceiling if ceiling else 0.0

    def unrecoverable_failures(self) -> list[str]:
        """Requirements scored 0 that cannot be remediated after the fact.

        FSR-3 and FSR-4 are the two requirements where a score of zero means the
        evidence is permanently lost or permanently unattested. Flagging them
        separately from the aggregate is the point: a tool can score respectably
        overall while failing precisely where failure is irreversible, and an
        aggregate score would conceal that.
        """
        return [
            fsr for fsr in ("FSR-3", "FSR-4")
            if fsr in self.scores and self.scores[fsr].score == 0
        ]

    def to_dict(self, weights: dict[str, float] | None = None) -> dict:
        return {
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "assessed_by": self.assessed_by,
            "assessment_date": self.assessment_date,
            "scope_note": self.scope_note,
            "complete": self.complete,
            "missing_criteria": self.missing,
            "scores": {k: v.to_dict() for k, v in sorted(self.scores.items())},
            "raw_total": self.raw_total(),
            "raw_max": MAX_SCORE * len(self.scores),
            "raw_percentage": round(self.raw_percentage(), 1),
            "weighted_total": round(self.weighted_total(weights), 2),
            "weighted_percentage": round(self.weighted_percentage(weights), 1),
            "unrecoverable_failures": self.unrecoverable_failures(),
        }


class ComparativeEvaluation:
    """Holds several assessments and renders the comparison."""

    def __init__(self, title: str, weights: dict[str, float] | None = None) -> None:
        self.title = title
        self.weights = weights or dict(DEFAULT_WEIGHTS)
        self.assessments: list[ToolAssessment] = []

    def add(self, assessment: ToolAssessment) -> None:
        if not assessment.complete:
            raise ValueError(
                f"assessment of {assessment.tool_name} is incomplete; missing {assessment.missing}. "
                "Partial assessments are refused because an incomplete row in a comparison table "
                "misrepresents the tool."
            )
        self.assessments.append(assessment)

    def ranked(self) -> list[ToolAssessment]:
        return sorted(self.assessments, key=lambda a: a.weighted_total(self.weights), reverse=True)

    def criterion_spread(self) -> dict[str, dict]:
        """Per-requirement distribution across tools.

        Identifies which requirements the field as a whole satisfies and which it
        does not. A requirement on which every surveyed tool scores 0 or 1 is a
        gap in the state of practice rather than a shortcoming of any one tool,
        and that distinction is a finding in its own right.
        """
        spread: dict[str, dict] = {}
        for fsr in FSR_IDS:
            values = [a.scores[fsr].score for a in self.assessments if fsr in a.scores]
            if not values:
                continue
            spread[fsr] = {
                "requirement": FSR_CATALOGUE[fsr],
                "weight": self.weights.get(fsr, 1.0),
                "scores": values,
                "min": min(values),
                "max": max(values),
                "mean": round(statistics.mean(values), 2),
                "field_wide_gap": max(values) <= 1,
            }
        return spread

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "weights": self.weights,
            "score_scale": SCORE_LABELS,
            "requirements": FSR_CATALOGUE,
            "assessments": [a.to_dict(self.weights) for a in self.ranked()],
            "criterion_spread": self.criterion_spread(),
        }

    # ---- rendering -----------------------------------------------------

    def markdown_matrix(self) -> str:
        """The comparison matrix, as a Markdown table ready for the report."""
        tools = self.ranked()
        header = "| Requirement | " + " | ".join(t.tool_name for t in tools) + " |"
        divider = "|---|" + "|".join([":-:"] * len(tools)) + "|"
        rows = [f"**{self.title}**", "", header, divider]

        for fsr in FSR_IDS:
            cells = []
            for tool in tools:
                s = tool.scores.get(fsr)
                cells.append(str(s.score) if s else "—")
            rows.append(f"| {fsr} | " + " | ".join(cells) + " |")

        rows.append("| **Raw total** | " + " | ".join(f"**{t.raw_total()}/{MAX_SCORE * len(FSR_IDS)}**" for t in tools) + " |")
        rows.append("| **Weighted %** | " + " | ".join(f"**{t.weighted_percentage(self.weights):.0f}%**" for t in tools) + " |")
        rows.append("")
        rows.append(f"Scale: {', '.join(f'{k} = {v}' for k, v in SCORE_LABELS.items())}")
        rows.append("")
        rows.append("Requirements:")
        for fsr, text in FSR_CATALOGUE.items():
            rows.append(f"- **{fsr}** — {text} (weight {self.weights.get(fsr, 1.0)})")
        return "\n".join(rows)

    def write_csv(self, path: str | Path) -> Path:
        """Long-format CSV, one row per tool per requirement.

        Long rather than wide so that the file can be loaded directly into R or
        pandas for the statistical treatment in Chapter 6 without reshaping.
        """
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow([
                "tool_name", "tool_version", "fsr_id", "requirement", "weight",
                "score", "score_label", "weighted_score", "justification", "evidence_reference",
            ])
            for assessment in self.ranked():
                for fsr in FSR_IDS:
                    s = assessment.scores.get(fsr)
                    if s is None:
                        continue
                    weight = self.weights.get(fsr, 1.0)
                    writer.writerow([
                        assessment.tool_name, assessment.tool_version, fsr,
                        FSR_CATALOGUE[fsr], weight, s.score, s.label,
                        round(s.score * weight, 3), s.justification, s.evidence_reference,
                    ])
        return out

    def write_json(self, path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8") as handle:
            json.dump(self.to_dict(), handle, indent=2, sort_keys=True)
        return out

    def narrative_findings(self) -> list[str]:
        """Observations the data supports, for drafting Chapter 6.

        These are generated from the scores so that the prose in the report is
        traceable to the instrument rather than asserted independently of it.
        """
        findings: list[str] = []
        spread = self.criterion_spread()

        field_gaps = [fsr for fsr, data in spread.items() if data["field_wide_gap"]]
        if field_gaps:
            findings.append(
                "No tool assessed scores above Partial on "
                + ", ".join(field_gaps)
                + ". These are gaps in the state of practice rather than shortcomings of any "
                "individual tool."
            )

        for assessment in self.ranked():
            unrecoverable = assessment.unrecoverable_failures()
            if unrecoverable:
                findings.append(
                    f"{assessment.tool_name} scores Absent on {', '.join(unrecoverable)}, where a "
                    "failure cannot be remediated after the fact: evidence not captured before "
                    "destruction cannot be recovered, and integrity not established at collection "
                    "cannot be established retrospectively."
                )

        if len(self.ranked()) >= 2:
            best, second = self.ranked()[0], self.ranked()[1]
            margin = best.weighted_percentage(self.weights) - second.weighted_percentage(self.weights)
            findings.append(
                f"{best.tool_name} scores highest at {best.weighted_percentage(self.weights):.0f}% "
                f"weighted, {margin:.0f} percentage points above {second.tool_name} "
                f"({second.weighted_percentage(self.weights):.0f}%)."
            )

        return findings


def load_assessments(path: str | Path) -> ComparativeEvaluation:
    """Load a comparative evaluation from the YAML assessment file."""
    import yaml

    with open(path, "r", encoding="utf-8") as handle:
        raw = yaml.safe_load(handle) or {}

    evaluation = ComparativeEvaluation(
        title=raw.get("title", "Forensic soundness comparison"),
        weights=raw.get("weights") or dict(DEFAULT_WEIGHTS),
    )
    for entry in raw.get("tools", []):
        assessment = ToolAssessment(
            tool_name=entry["tool_name"],
            tool_version=entry.get("tool_version", "unspecified"),
            assessed_by=entry.get("assessed_by", "unspecified"),
            assessment_date=entry.get("assessment_date", "unspecified"),
            scope_note=entry.get("scope_note", ""),
        )
        for fsr, detail in (entry.get("scores") or {}).items():
            assessment.score(
                fsr,
                int(detail["score"]),
                str(detail["justification"]),
                str(detail.get("evidence_reference", "")),
            )
        evaluation.add(assessment)
    return evaluation


def summarise_acquisition_runs(evidence_root: str | Path) -> dict:
    """Aggregate FSR self-assertions and timings across every sealed acquisition.

    This is the function that produces the empirical half of Chapter 6: the
    comparative matrix above is a reasoned assessment, whereas this reports what
    actually happened across the experimental runs.
    """
    from .integrity import iter_manifests

    manifests = [m for m in iter_manifests(evidence_root) if not m.get("_unreadable")]
    if not manifests:
        return {"acquisitions": 0, "note": "no sealed acquisitions found"}

    per_fsr: dict[str, dict[str, int]] = {fsr: {"met": 0, "unmet": 0} for fsr in FSR_IDS}
    artefact_counts: list[int] = []
    warning_counts: list[int] = []

    for manifest in manifests:
        for fsr, met in (manifest.get("fsr_assertions") or {}).items():
            if fsr in per_fsr:
                per_fsr[fsr]["met" if met else "unmet"] += 1
        artefact_counts.append(len(manifest.get("artefacts", [])))
        warning_counts.append(len(manifest.get("warnings", [])))

    def stats(values: list[int]) -> dict:
        if not values:
            return {}
        ordered = sorted(values)
        return {
            "n": len(ordered),
            "min": ordered[0],
            "median": ordered[len(ordered) // 2],
            "mean": round(statistics.mean(ordered), 2),
            "max": ordered[-1],
        }

    return {
        "acquisitions": len(manifests),
        "fsr_assertion_rates": {
            fsr: {
                **counts,
                "met_percentage": round(
                    100.0 * counts["met"] / (counts["met"] + counts["unmet"]), 1
                ) if (counts["met"] + counts["unmet"]) else None,
            }
            for fsr, counts in per_fsr.items()
        },
        "artefacts_per_acquisition": stats(artefact_counts),
        "warnings_per_acquisition": stats(warning_counts),
        "note": (
            "Assertion rates are the tool's own self-assessments aggregated across runs. "
            "They describe how often the tool judged a requirement met, which is a claim to be "
            "corroborated by independent verification, not a substitute for it."
        ),
    }
