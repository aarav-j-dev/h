"""
Tests for the chain-of-custody ledger.

The adversarial tests here matter particularly, because the ledger is the tool's
answer to the objection that an automated acquisition has no human custodian. If
the ledger could be edited undetectably, that answer would fail.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from k8sfact.custody import CustodyLedger, read_ledger, summarise_ledger, verify_ledger


def _ledger(tmp_path: Path) -> CustodyLedger:
    return CustodyLedger(
        tmp_path / "chain_of_custody.jsonl",
        case_reference="TEST-CASE-001",
        actor_identity="system:serviceaccount:k8s-fact:collector",
        authority="test protocol",
    )


def test_entries_are_sequenced_and_chained(tmp_path: Path):
    ledger = _ledger(tmp_path)
    for i in range(5):
        ledger.record(
            activity="acquisition", action=f"step-{i}", outcome="success",
            acquisition_id="acq-1", subject="ns/pod",
        )
    entries = list(read_ledger(tmp_path / "chain_of_custody.jsonl"))
    assert [e["sequence"] for e in entries] == [0, 1, 2, 3, 4]
    for index in range(1, len(entries)):
        assert entries[index]["previous_entry_digest"] == entries[index - 1]["entry_digest"]


def test_intact_ledger_verifies(tmp_path: Path):
    ledger = _ledger(tmp_path)
    for activity in ("identification", "collection", "acquisition", "preservation"):
        ledger.record(activity=activity, action="x", outcome="success",
                      acquisition_id="acq-1", subject="ns/pod")
    report = verify_ledger(tmp_path / "chain_of_custody.jsonl")
    assert report["intact"] is True
    assert report["entries"] == 4
    assert not report["tampered_entries"]


def test_ledger_detects_edited_entry(tmp_path: Path):
    """Scenario: someone rewrites the recorded outcome of a failed step."""
    path = tmp_path / "chain_of_custody.jsonl"
    ledger = _ledger(tmp_path)
    ledger.record(activity="acquisition", action="collect", outcome="failure",
                  acquisition_id="acq-1", subject="ns/pod", error="RBAC denied")
    ledger.record(activity="preservation", action="seal", outcome="success",
                  acquisition_id="acq-1", subject="ns/pod")

    lines = path.read_text(encoding="utf-8").strip().split("\n")
    doctored = json.loads(lines[0])
    doctored["outcome"] = "success"
    doctored["error"] = ""
    lines[0] = json.dumps(doctored, sort_keys=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = verify_ledger(path)
    assert report["intact"] is False
    assert report["tampered_entries"], "editing an entry must be detected"
    assert report["tampered_entries"][0]["sequence"] == 0


def test_ledger_detects_deleted_entry(tmp_path: Path):
    """Scenario: an inconvenient step is removed from the record."""
    path = tmp_path / "chain_of_custody.jsonl"
    ledger = _ledger(tmp_path)
    for i in range(4):
        ledger.record(activity="acquisition", action=f"step-{i}", outcome="success",
                      acquisition_id="acq-1", subject="ns/pod")

    lines = path.read_text(encoding="utf-8").strip().split("\n")
    del lines[1]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = verify_ledger(path)
    assert report["intact"] is False
    assert report["broken_links"] or report["sequence_gaps"]


def test_ledger_detects_inserted_entry(tmp_path: Path):
    """Scenario: a fabricated step is inserted to fill a gap in the narrative."""
    path = tmp_path / "chain_of_custody.jsonl"
    ledger = _ledger(tmp_path)
    ledger.record(activity="identification", action="trigger", outcome="success",
                  acquisition_id="acq-1", subject="ns/pod")
    ledger.record(activity="preservation", action="seal", outcome="success",
                  acquisition_id="acq-1", subject="ns/pod")

    lines = path.read_text(encoding="utf-8").strip().split("\n")
    fabricated = json.loads(lines[0])
    fabricated["sequence"] = 1
    fabricated["action"] = "fabricated_acquisition_step"
    lines.insert(1, json.dumps(fabricated, sort_keys=True))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    report = verify_ledger(path)
    assert report["intact"] is False


def test_ledger_resumes_after_restart(tmp_path: Path):
    """A collector restart must continue the same chain, not start a new one."""
    path = tmp_path / "chain_of_custody.jsonl"
    first = _ledger(tmp_path)
    first.record(activity="acquisition", action="before-restart", outcome="success",
                 acquisition_id="acq-1", subject="ns/pod")
    tip = first.tip_digest

    second = _ledger(tmp_path)  # simulates a fresh process
    second.record(activity="acquisition", action="after-restart", outcome="success",
                  acquisition_id="acq-2", subject="ns/pod")

    entries = list(read_ledger(path))
    assert len(entries) == 2
    assert entries[1]["sequence"] == 1
    assert entries[1]["previous_entry_digest"] == tip
    assert verify_ledger(path)["intact"] is True


def test_ledger_rejects_unknown_activity(tmp_path: Path):
    ledger = _ledger(tmp_path)
    with pytest.raises(ValueError):
        ledger.record(activity="freestyle", action="x", outcome="success",
                      acquisition_id="a", subject="s")


def test_ledger_is_thread_safe(tmp_path: Path):
    """Collectors run concurrently; interleaved writes must not break the chain."""
    path = tmp_path / "chain_of_custody.jsonl"
    ledger = _ledger(tmp_path)

    def writer(index: int) -> None:
        for i in range(20):
            ledger.record(activity="acquisition", action=f"t{index}-{i}", outcome="success",
                          acquisition_id="acq-1", subject="ns/pod")

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    report = verify_ledger(path)
    assert report["entries"] == 120
    assert report["intact"] is True, f"concurrency broke the chain: {report}"


def test_ledger_records_failures_and_refusals(tmp_path: Path):
    """Completeness means recording what did not happen, not only what did."""
    ledger = _ledger(tmp_path)
    ledger.record(activity="acquisition", action="checkpoint", outcome="refused",
                  acquisition_id="a", subject="ns/pod",
                  detail="kubelet checkpoint endpoint absent")
    ledger.record(activity="acquisition", action="velero", outcome="failure",
                  acquisition_id="a", subject="ns/pod", error="RBAC denied")
    summary = summarise_ledger(tmp_path / "chain_of_custody.jsonl")
    assert summary["by_outcome"]["refused"] == 1
    assert summary["by_outcome"]["failure"] == 1


def test_summary_flags_missing_iso_activities(tmp_path: Path):
    """A ledger lacking an ISO/IEC 27037 activity must be flagged as incomplete."""
    ledger = _ledger(tmp_path)
    ledger.record(activity="identification", action="x", outcome="success",
                  acquisition_id="a", subject="s")
    summary = summarise_ledger(tmp_path / "chain_of_custody.jsonl")
    assert "acquisition" in summary["missing_activities"]
    assert "preservation" in summary["missing_activities"]


def test_truncated_final_line_is_reported_not_silently_dropped(tmp_path: Path):
    """A crash mid-write must be visible, since it marks the end of the record."""
    path = tmp_path / "chain_of_custody.jsonl"
    ledger = _ledger(tmp_path)
    ledger.record(activity="acquisition", action="complete", outcome="success",
                  acquisition_id="a", subject="s")
    with open(path, "a", encoding="utf-8") as handle:
        handle.write('{"sequence": 1, "action": "trunc')

    report = verify_ledger(path)
    assert report["unreadable_lines"], "a truncated entry must be surfaced"
    assert report["intact"] is False
