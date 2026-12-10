"""
Tests for the integrity layer.

These tests do more than guard against regression. The dissertation claims that
the evidence package is tamper-evident; a claim of that kind is only credible if
it has been tested adversarially. Each test in the tampering section therefore
performs an actual modification — altering a byte, removing an artefact,
substituting a manifest, re-ordering the chain — and asserts that verification
detects it. The test output is cited in Chapter 6 as the basis for the FSR-5
assertion, which is otherwise only a structural claim.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from k8sfact.integrity import (
    ArtefactRecord,
    EvidenceManifest,
    canonical_json,
    merkle_proof,
    merkle_root,
    sha256_bytes,
    verify_chain,
    verify_manifest_artefacts,
    verify_manifest_self_digest,
    verify_merkle_proof,
)


# ---- hashing ----------------------------------------------------------


def test_sha256_matches_known_value():
    """Anchor against a published digest so a library change cannot go unnoticed."""
    assert sha256_bytes(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_canonical_json_is_order_independent():
    """Key order must not affect the digest, or re-verification would be fragile."""
    a = {"b": 2, "a": 1, "c": {"y": 2, "x": 1}}
    b = {"a": 1, "c": {"x": 1, "y": 2}, "b": 2}
    assert canonical_json(a) == canonical_json(b)
    assert sha256_bytes(canonical_json(a)) == sha256_bytes(canonical_json(b))


def test_canonical_json_preserves_non_ascii():
    """Non-ASCII content must survive; escaping it would alter the evidence."""
    payload = {"command": "echo 'café'"}
    assert "café" in canonical_json(payload).decode("utf-8")


# ---- Merkle tree ------------------------------------------------------


def test_merkle_root_empty_set_is_defined():
    """An acquisition that captured nothing still has a defined root."""
    assert merkle_root([]) == sha256_bytes(b"")


def test_merkle_root_single_leaf():
    digests = [sha256_bytes(b"one")]
    assert len(merkle_root(digests)) == 64


def test_merkle_root_changes_when_any_leaf_changes():
    base = [sha256_bytes(f"artefact-{i}".encode()) for i in range(7)]
    original = merkle_root(base)
    altered = list(base)
    altered[3] = sha256_bytes(b"tampered")
    assert merkle_root(altered) != original


def test_merkle_root_is_order_sensitive():
    """Re-ordering artefacts must change the root: order is part of the record."""
    base = [sha256_bytes(f"a-{i}".encode()) for i in range(5)]
    reordered = [base[1], base[0]] + base[2:]
    assert merkle_root(base) != merkle_root(reordered)


def test_merkle_root_resists_duplicate_promotion_ambiguity():
    """An odd final node is promoted, not duplicated.

    Duplicating it would mean an n-leaf tree and an (n+1)-leaf tree whose last
    leaf repeats could share a root, which is the CVE-2012-2459 class of defect.
    """
    three = [sha256_bytes(str(i).encode()) for i in range(3)]
    four = three + [three[-1]]
    assert merkle_root(three) != merkle_root(four)


@pytest.mark.parametrize("size", [1, 2, 3, 4, 5, 8, 9, 16, 17, 31])
def test_merkle_proof_verifies_for_every_index(size):
    digests = [sha256_bytes(f"artefact-{i}".encode()) for i in range(size)]
    root = merkle_root(digests)
    for index in range(size):
        proof = merkle_proof(digests, index)
        assert verify_merkle_proof(digests[index], proof, root), f"proof failed at index {index}/{size}"


def test_merkle_proof_fails_for_wrong_leaf():
    digests = [sha256_bytes(f"a-{i}".encode()) for i in range(6)]
    root = merkle_root(digests)
    proof = merkle_proof(digests, 2)
    assert not verify_merkle_proof(sha256_bytes(b"not-in-the-set"), proof, root)


def test_merkle_proof_rejects_out_of_range_index():
    with pytest.raises(IndexError):
        merkle_proof([sha256_bytes(b"x")], 5)


# ---- manifest ---------------------------------------------------------


def _record(name: str, content: bytes) -> ArtefactRecord:
    return ArtefactRecord(
        name=name,
        layer="pod_descriptor",
        relative_path=f"artefacts/pod_descriptor/{name}.json",
        size_bytes=len(content),
        digest=sha256_bytes(content),
        collector="TestCollector",
        source_description="synthetic test artefact",
        acquisition_method="constructed in the test suite",
    )


def _manifest(n: int = 3) -> EvidenceManifest:
    manifest = EvidenceManifest(
        acquisition_id="20261208T120000Z-test-abc123",
        cluster_id="test-cluster",
        trigger_reference="deadbeefdeadbeef",
        case_reference="TEST-CASE",
        tool_name="K8s-FACT",
        tool_version="1.0.0",
        acquisition_started="2026-12-08T12:00:00.000000+00:00",
    )
    for i in range(n):
        manifest.add(_record(f"artefact-{i}", f"content-{i}".encode()))
    return manifest


def test_manifest_self_digest_verifies():
    body = _manifest().finalise()
    assert verify_manifest_self_digest(body)


def test_manifest_self_digest_detects_field_tampering():
    """The scenario: someone edits the recorded authority after the fact."""
    body = _manifest().finalise()
    body["authority"] = "fabricated authority inserted after sealing"
    assert not verify_manifest_self_digest(body)


def test_manifest_self_digest_detects_artefact_removal():
    body = _manifest(4).finalise()
    body["artefacts"].pop(1)
    assert not verify_manifest_self_digest(body)


def test_manifest_without_digest_fails_verification():
    """An unsealed manifest must not verify as sealed."""
    manifest = _manifest()
    assert not verify_manifest_self_digest(manifest.to_dict())


def test_manifest_merkle_root_recomputes():
    manifest = _manifest(5)
    body = manifest.finalise()
    assert body["merkle_root"] == merkle_root([a["digest"] for a in body["artefacts"]])


# ---- artefact verification against disk -------------------------------


def test_artefact_verification_passes_for_intact_files(tmp_path: Path):
    package = tmp_path / "pkg"
    (package / "artefacts" / "pod_descriptor").mkdir(parents=True)

    manifest = EvidenceManifest(
        acquisition_id="t", cluster_id="c", trigger_reference="r", case_reference="k",
        tool_name="K8s-FACT", tool_version="1.0.0", acquisition_started="now",
    )
    for i in range(3):
        content = f"artefact body {i}".encode()
        path = package / "artefacts" / "pod_descriptor" / f"a{i}.json"
        path.write_bytes(content)
        manifest.add(
            ArtefactRecord(
                name=f"a{i}", layer="pod_descriptor",
                relative_path=f"artefacts/pod_descriptor/a{i}.json",
                size_bytes=len(content), digest=sha256_bytes(content),
            )
        )
    body = manifest.finalise()
    rows = verify_manifest_artefacts(body, package)
    assert all(r["match"] for r in rows)
    assert all(r["present"] for r in rows)


def test_artefact_verification_detects_single_byte_change(tmp_path: Path):
    """The canonical tampering scenario: one byte of one artefact is altered."""
    package = tmp_path / "pkg"
    (package / "artefacts" / "container_logs").mkdir(parents=True)
    original = b"2026-12-08T12:00:00Z GET /healthz 200\n"
    path = package / "artefacts" / "container_logs" / "app.current.log"
    path.write_bytes(original)

    manifest = EvidenceManifest(
        acquisition_id="t", cluster_id="c", trigger_reference="r", case_reference="k",
        tool_name="K8s-FACT", tool_version="1.0.0", acquisition_started="now",
    )
    manifest.add(
        ArtefactRecord(
            name="app.current", layer="container_logs",
            relative_path="artefacts/container_logs/app.current.log",
            size_bytes=len(original), digest=sha256_bytes(original),
        )
    )
    body = manifest.finalise()

    # Tamper: change the status code from 200 to 500, preserving the length so
    # that a size-only check would miss it.
    path.write_bytes(original.replace(b"200", b"500"))

    rows = verify_manifest_artefacts(body, package)
    assert rows[0]["present"] is True
    assert rows[0]["size_match"] is True, "length is unchanged, so size alone would not detect this"
    assert rows[0]["match"] is False, "digest must detect the substitution"


def test_artefact_verification_detects_deletion(tmp_path: Path):
    package = tmp_path / "pkg"
    (package / "artefacts" / "pod_runtime").mkdir(parents=True)
    content = b"{}"
    path = package / "artefacts" / "pod_runtime" / "processes.json"
    path.write_bytes(content)

    manifest = EvidenceManifest(
        acquisition_id="t", cluster_id="c", trigger_reference="r", case_reference="k",
        tool_name="K8s-FACT", tool_version="1.0.0", acquisition_started="now",
    )
    manifest.add(
        ArtefactRecord(
            name="processes", layer="pod_runtime",
            relative_path="artefacts/pod_runtime/processes.json",
            size_bytes=len(content), digest=sha256_bytes(content),
        )
    )
    body = manifest.finalise()
    path.unlink()

    rows = verify_manifest_artefacts(body, package)
    assert rows[0]["present"] is False
    assert rows[0]["match"] is False


# ---- chain ------------------------------------------------------------


def _chain(length: int) -> list[dict]:
    manifests: list[dict] = []
    previous = ""
    for i in range(length):
        manifest = _manifest(2)
        manifest.acquisition_id = f"acq-{i:03d}"
        body = manifest.finalise(previous_manifest_digest=previous, chain_index=i)
        manifests.append(body)
        previous = body["manifest_digest"]
    return manifests


def test_intact_chain_verifies():
    report = verify_chain(_chain(5))
    assert report["intact"] is True
    assert report["links_checked"] == 4
    assert not report["broken_links"]


def test_chain_detects_removed_package():
    """Deleting a middle acquisition must be detectable."""
    chain = _chain(5)
    del chain[2]
    report = verify_chain(chain)
    assert report["intact"] is False
    assert report["index_gaps"] or report["broken_links"]


def test_chain_detects_substituted_manifest():
    """Replacing a package with a forged one breaks the link to its successor."""
    chain = _chain(4)
    forged = _manifest(2)
    forged.acquisition_id = "acq-001"
    chain[1] = forged.finalise(previous_manifest_digest=chain[0]["manifest_digest"], chain_index=1)
    report = verify_chain(chain)
    assert report["intact"] is False
    assert any(link["position"] == 2 for link in report["broken_links"])


def test_chain_detects_absent_head():
    """A chain whose first manifest references a predecessor is incomplete."""
    chain = _chain(3)[1:]
    report = verify_chain(chain)
    assert report["intact"] is False


def test_chain_of_length_one_is_intact():
    report = verify_chain(_chain(1))
    assert report["intact"] is True
    assert report["links_checked"] == 0


# ---- compression round-trip (regression) ------------------------------


def test_compressed_artefact_verifies_against_plaintext_digest(tmp_path: Path):
    """Regression: the manifest digest is of the plaintext, so the verifier must
    decompress a .gz artefact before hashing. This was the defect the offline
    demonstration surfaced: with compression on, every artefact mismatched because
    the verifier was hashing the gzip container rather than its contents."""
    from k8sfact.config import StorePolicy
    from k8sfact.store import EvidenceStore, artefact_record_from_result

    policy = StorePolicy()
    policy.local_root = str(tmp_path / "ev")
    policy.compress_artefacts = True
    policy.set_read_only_after_seal = False
    store = EvidenceStore(policy)

    package = store.create_package("acq-compress-1")
    payload = {"processes": [{"pid": 1, "cmd": "/usr/bin/app"}], "note": "x" * 5000}
    result = store.write_json_artefact(package, "pod_runtime", "processes.json", payload)
    assert result["relative_path"].endswith(".gz"), "artefact should be compressed"

    manifest = EvidenceManifest(
        acquisition_id="acq-compress-1", cluster_id="c", trigger_reference="r",
        case_reference="k", tool_name="K8s-FACT", tool_version="1.0.0", acquisition_started="now",
    )
    manifest.add(
        artefact_record_from_result(
            "processes", "pod_runtime", result,
            collector="t", source_description="s", acquisition_method="m",
        )
    )
    body = manifest.finalise()

    rows = verify_manifest_artefacts(body, package)
    assert rows[0]["match"] is True, "compressed artefact must verify against its plaintext digest"
    assert rows[0]["size_match"] is True, "size must match the plaintext size, not the compressed size"
