"""
Integrity primitives for K8s-FACT.

This module implements the integrity layer that distinguishes K8s-FACT from the
existing container forensics tooling surveyed in Chapter 3. Three mechanisms are
provided:

1. **Hash at source (FSR-4).** Every artefact is digested with SHA-256 as it is
   streamed to the evidence store, not after the package is assembled. The digest
   is therefore computed over the bytes as acquired, which is the point at which
   ISO/IEC 27037:2012 requires integrity to be established.

2. **Merkle manifest (FSR-5).** The per-artefact digests are combined into a
   binary Merkle tree whose root commits to the entire evidence set. Any single
   artefact can subsequently be proven to belong to the package by disclosing
   only log2(n) sibling hashes, which means selective disclosure is possible
   without breaking the integrity proof of the remainder — relevant where a
   package contains material subject to differing disclosure obligations.

3. **Hash chain (FSR-5).** Each acquisition manifest embeds the Merkle root of
   the immediately preceding acquisition for the same cluster. Acquisitions are
   therefore totally ordered and an attacker who deletes or substitutes an
   intermediate package breaks the chain detectably. This generalises the
   snapshot-chain concept of Stoyanov et al. (2026) from the CRIU checkpoint
   layer up to the orchestration layer, where it also covers control-plane
   artefacts that checkpoints do not capture.

Design note on algorithm choice: SHA-256 is specified rather than MD5 or SHA-1.
Both of the latter have practical collision attacks and their use would give
opposing counsel a straightforward route to challenging evidential integrity,
notwithstanding that they remain in use in some legacy forensic tooling.
"""

from __future__ import annotations

import hashlib
import zlib
import hmac
import json
import os
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator, Sequence

# 1 MiB read window. Chosen so that acquisition of a large layer archive does
# not materialise the whole artefact in the collector's memory, which matters
# because the collector runs as a pod subject to the same memory limits as any
# other workload (FSR-9, least intrusiveness).
CHUNK_SIZE = 1024 * 1024

HASH_ALGORITHM = "sha256"
MERKLE_LEAF_PREFIX = b"\x00"
MERKLE_NODE_PREFIX = b"\x01"


def utcnow_iso() -> str:
    """Return an RFC 3339 timestamp in UTC with explicit offset.

    All timestamps in an evidence package are UTC with an explicit offset.
    Recording local time without an offset is a recurring defect in incident
    records and makes cross-jurisdictional correlation unreliable (FSR-10).
    """
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def sha256_bytes(data: bytes) -> str:
    """Digest an in-memory byte string."""
    return hashlib.sha256(data).hexdigest()


def sha256_stream(stream: BinaryIO, sink: BinaryIO | None = None) -> tuple[str, int]:
    """Digest a stream, optionally tee-ing it to ``sink`` as it is read.

    Returns ``(hex_digest, bytes_read)``.

    The tee is the mechanism by which hashing-at-source is achieved: the digest
    is computed over exactly the bytes written to the evidence store, so there
    is no window in which the stored artefact and its digest could diverge.
    """
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        digest.update(chunk)
        total += len(chunk)
        if sink is not None:
            sink.write(chunk)
    return digest.hexdigest(), total


def sha256_file(path: str | os.PathLike[str]) -> tuple[str, int]:
    """Digest a file already resident on disk (used by the verifier).

    Artefacts stored with compression carry a ``.gz`` suffix. The manifest digest
    was computed over the *plaintext* bytes as acquired, not over the compressed
    container (see ``store._DigestingWriter`` and the justification there), so to
    re-verify, the verifier must decompress first and hash the result. Hashing the
    compressed bytes would make verification fail on every compressed artefact —
    which is exactly the defect the offline demonstration surfaced — because the
    compressed form is not what the digest commits to.
    """
    path = os.fspath(path)
    if str(path).endswith(".gz"):
        import gzip

        with gzip.open(path, "rb") as handle:
            return sha256_stream(handle)
    with open(path, "rb") as handle:
        return sha256_stream(handle)


def _merkle_leaf(digest_hex: str) -> bytes:
    """Hash a leaf with a domain-separation prefix.

    The prefix prevents second-preimage attacks in which an internal node of the
    tree is replayed as a leaf. This is the standard RFC 6962 construction.
    """
    return hashlib.sha256(MERKLE_LEAF_PREFIX + bytes.fromhex(digest_hex)).digest()


def _merkle_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(MERKLE_NODE_PREFIX + left + right).digest()


def merkle_root(digests_hex: Sequence[str]) -> str:
    """Compute the Merkle root over an ordered sequence of artefact digests.

    An empty evidence set yields the digest of the empty string, which is
    recorded explicitly rather than treated as an error: an acquisition that
    legitimately captured nothing (for example, because the pod had already been
    destroyed) is itself an evidential fact that must be preserved and attested.
    """
    if not digests_hex:
        return hashlib.sha256(b"").hexdigest()

    layer = [_merkle_leaf(d) for d in digests_hex]
    while len(layer) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(layer), 2):
            if i + 1 < len(layer):
                nxt.append(_merkle_node(layer[i], layer[i + 1]))
            else:
                # Odd node is promoted unchanged rather than duplicated. Duplicating
                # it would admit the known CVE-2012-2459 style ambiguity in which
                # two distinct trees share a root.
                nxt.append(layer[i])
        layer = nxt
    return layer[0].hex()


def merkle_proof(digests_hex: Sequence[str], index: int) -> list[dict[str, str]]:
    """Produce an inclusion proof for the artefact at ``index``.

    Each proof element records the sibling hash and which side it sits on, which
    is sufficient for an independent party to recompute the root.
    """
    if not 0 <= index < len(digests_hex):
        raise IndexError(f"index {index} outside evidence set of {len(digests_hex)}")

    layer = [_merkle_leaf(d) for d in digests_hex]
    pos = index
    proof: list[dict[str, str]] = []
    while len(layer) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(layer), 2):
            if i + 1 < len(layer):
                if i == pos:
                    proof.append({"side": "right", "hash": layer[i + 1].hex()})
                elif i + 1 == pos:
                    proof.append({"side": "left", "hash": layer[i].hex()})
                nxt.append(_merkle_node(layer[i], layer[i + 1]))
            else:
                nxt.append(layer[i])
        pos //= 2
        layer = nxt
    return proof


def verify_merkle_proof(leaf_digest_hex: str, proof: Iterable[dict[str, str]], root_hex: str) -> bool:
    """Recompute a Merkle root from a leaf and its inclusion proof."""
    acc = _merkle_leaf(leaf_digest_hex)
    for step in proof:
        sibling = bytes.fromhex(step["hash"])
        if step["side"] == "right":
            acc = _merkle_node(acc, sibling)
        elif step["side"] == "left":
            acc = _merkle_node(sibling, acc)
        else:
            return False
    return hmac.compare_digest(acc.hex(), root_hex)


@dataclass
class ArtefactRecord:
    """One acquired artefact and its integrity metadata.

    ``collection_started`` and ``collection_completed`` bracket the acquisition
    of this specific artefact. Recording both, rather than a single timestamp,
    makes the acquisition window explicit; where an artefact is acquired from a
    live and changing system the window is the interval over which the artefact
    may be internally inconsistent, in the sense formalised by Ottmann et al.
    (2022) for memory snapshots.
    """

    name: str
    layer: str
    relative_path: str
    size_bytes: int
    digest: str
    digest_algorithm: str = HASH_ALGORITHM
    collection_started: str = field(default_factory=utcnow_iso)
    collection_completed: str = field(default_factory=utcnow_iso)
    collector: str = ""
    source_description: str = ""
    acquisition_method: str = ""
    # Set where the collector can determine that the artefact is a verbatim copy
    # of a stable source (e.g. a completed log file) as opposed to a sample of a
    # changing one (e.g. a live process table).
    source_stable: bool | None = None
    notes: str = ""
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class EvidenceManifest:
    """The integrity manifest for a single acquisition.

    The manifest is the authoritative description of what was acquired. It is
    written last, so its presence is also the signal that an acquisition ran to
    completion; a package containing artefacts but no manifest denotes an
    interrupted acquisition and is reported as such by the verifier rather than
    being silently treated as valid.
    """

    acquisition_id: str
    cluster_id: str
    trigger_reference: str
    case_reference: str
    tool_name: str
    tool_version: str
    acquisition_started: str
    acquisition_completed: str = ""
    artefacts: list[ArtefactRecord] = field(default_factory=list)
    merkle_root: str = ""
    previous_manifest_digest: str = ""
    chain_index: int = 0
    manifest_digest: str = ""
    authority: str = ""
    operator: str = ""
    time_source: str = ""
    fsr_assertions: dict[str, bool] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def add(self, record: ArtefactRecord) -> None:
        self.artefacts.append(record)

    def finalise(self, previous_manifest_digest: str = "", chain_index: int = 0) -> dict:
        """Seal the manifest: compute the Merkle root, link the chain, self-digest.

        The self-digest is computed over the manifest with ``manifest_digest``
        set to the empty string, so that verification is a deterministic
        recomputation rather than requiring the field to be stripped by
        convention.
        """
        self.acquisition_completed = utcnow_iso()
        self.merkle_root = merkle_root([a.digest for a in self.artefacts])
        self.previous_manifest_digest = previous_manifest_digest
        self.chain_index = chain_index
        self.manifest_digest = ""
        body = self.to_dict()
        self.manifest_digest = sha256_bytes(canonical_json(body))
        body["manifest_digest"] = self.manifest_digest
        return body

    def to_dict(self) -> dict:
        data = asdict(self)
        data["artefacts"] = [a.to_dict() for a in self.artefacts]
        return data


def canonical_json(obj: object) -> bytes:
    """Serialise deterministically for hashing.

    Keys are sorted and separators fixed so that the digest of a manifest is a
    function of its content alone and not of Python's dict ordering or of the
    formatting choices of whatever wrote it. Without this, re-verification on a
    different interpreter version could spuriously fail.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def verify_manifest_self_digest(manifest: dict) -> bool:
    """Recompute and compare a manifest's own digest."""
    claimed = manifest.get("manifest_digest", "")
    if not claimed:
        return False
    body = dict(manifest)
    body["manifest_digest"] = ""
    return hmac.compare_digest(sha256_bytes(canonical_json(body)), claimed)


def verify_manifest_artefacts(manifest: dict, package_root: str | os.PathLike[str]) -> list[dict]:
    """Re-hash every artefact on disk and compare against the manifest.

    Returns one result row per artefact. Missing files are reported as failures
    with ``present=False`` rather than raising, so that a single missing artefact
    does not prevent verification of the remainder — a partial verification
    result is more useful to an investigator than an exception.
    """
    root = Path(package_root)
    results: list[dict] = []
    for record in manifest.get("artefacts", []):
        path = root / record["relative_path"]
        row = {
            "name": record["name"],
            "relative_path": record["relative_path"],
            "expected_digest": record["digest"],
            "present": path.is_file(),
            "actual_digest": None,
            "size_match": None,
            "match": False,
        }
        if row["present"]:
            try:
                actual, size = sha256_file(path)
            except (OSError, EOFError, ValueError, zlib.error) as exc:
                # A corrupt artefact — for example a compressed artefact whose
                # bytes have been altered so it no longer decompresses — is a
                # verification failure, not a reason to abort the whole report.
                # Reported as present-but-unreadable with the error, which is a
                # finding an investigator can act on; raising here would prevent
                # the remaining artefacts from being checked at all.
                row["actual_digest"] = None
                row["size_match"] = False
                row["match"] = False
                row["unreadable"] = f"{type(exc).__name__}: {exc}"
            else:
                row["actual_digest"] = actual
                row["size_match"] = size == record["size_bytes"]
                row["match"] = hmac.compare_digest(actual, record["digest"]) and row["size_match"]
        results.append(row)
    return results


def verify_chain(manifests: Sequence[dict]) -> dict:
    """Verify the hash chain across an ordered sequence of manifests.

    ``manifests`` must be ordered by ``chain_index`` ascending. The function
    checks that each manifest's ``previous_manifest_digest`` equals the actual
    self-digest of its predecessor and that indices are contiguous. A gap in the
    indices is reported separately from a hash mismatch because the two have
    different investigative meanings: a gap suggests a package was removed or
    never written, whereas a mismatch suggests one was altered.
    """
    report: dict = {"links_checked": 0, "broken_links": [], "index_gaps": [], "intact": True}
    ordered = sorted(manifests, key=lambda m: m.get("chain_index", 0))

    for position, manifest in enumerate(ordered):
        expected_index = position
        actual_index = manifest.get("chain_index", 0)
        if actual_index != expected_index:
            report["index_gaps"].append(
                {
                    "position": position,
                    "expected_index": expected_index,
                    "actual_index": actual_index,
                    "acquisition_id": manifest.get("acquisition_id"),
                }
            )
            report["intact"] = False

        if position == 0:
            # Genesis manifest: its predecessor digest must be empty. A non-empty
            # value means the chain's true head is absent from the set supplied.
            if manifest.get("previous_manifest_digest"):
                report["broken_links"].append(
                    {
                        "position": position,
                        "acquisition_id": manifest.get("acquisition_id"),
                        "reason": "genesis manifest references an absent predecessor",
                    }
                )
                report["intact"] = False
            continue

        predecessor = ordered[position - 1]
        expected = predecessor.get("manifest_digest", "")
        actual = manifest.get("previous_manifest_digest", "")
        report["links_checked"] += 1
        if not expected or not hmac.compare_digest(actual, expected):
            report["broken_links"].append(
                {
                    "position": position,
                    "acquisition_id": manifest.get("acquisition_id"),
                    "expected_previous_digest": expected,
                    "recorded_previous_digest": actual,
                    "reason": "predecessor digest mismatch",
                }
            )
            report["intact"] = False

    return report


def iter_manifests(evidence_root: str | os.PathLike[str]) -> Iterator[dict]:
    """Yield every manifest under an evidence root, newest last."""
    root = Path(evidence_root)
    for manifest_path in sorted(root.glob("*/manifest.json")):
        try:
            with open(manifest_path, "r", encoding="utf-8") as handle:
                yield json.load(handle)
        except (OSError, json.JSONDecodeError):
            # A corrupt manifest is itself a finding; surface it as a sentinel so
            # the verifier reports it rather than skipping it silently.
            yield {
                "acquisition_id": manifest_path.parent.name,
                "_unreadable": True,
                "_path": str(manifest_path),
            }
