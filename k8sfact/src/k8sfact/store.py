"""
Evidence store for K8s-FACT.

The store is responsible for writing artefacts to durable media while computing
their digests over exactly the bytes written, and for sealing a completed package
so that subsequent modification is either prevented or detectable.

A package is a directory named for its acquisition identifier:

    <evidence_root>/
        20261208T143201Z-7f3a1c-payments-api-7d9f8b-xk2lm/
            manifest.json                 <- integrity manifest, written last
            config_fingerprint.json       <- effective policy at acquisition time
            artefacts/
                pod_runtime/processes.json
                container_logs/app.current.log
                pod_descriptor/pod.json
                cluster_context/events.json
                volume_snapshot/velero-backup.json
                control_plane_audit/audit-window.jsonl
        chain_of_custody.jsonl            <- ledger, shared across acquisitions
        chain_tip.json                    <- chain head pointer

The chain tip is stored separately from the packages so that the ordering of
packages survives the loss of any individual package: if a package is deleted,
the tip still records the digest that the next package chained to, and the gap
is therefore detectable rather than silent.
"""

from __future__ import annotations

import gzip
import io
import json
import logging
import os
import stat
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Iterator

from .config import StorePolicy
from .integrity import (
    ArtefactRecord,
    canonical_json,
    sha256_bytes,
    sha256_stream,
    utcnow_iso,
)

log = logging.getLogger(__name__)

CHAIN_TIP_FILENAME = "chain_tip.json"
MANIFEST_FILENAME = "manifest.json"
ARTEFACT_SUBDIR = "artefacts"


class EvidenceStore:
    """Local filesystem evidence store.

    The Azure Blob backend is implemented as a post-seal replication step rather
    than as a streaming target. Streaming directly to object storage would couple
    acquisition latency to network latency, and acquisition latency is the budget
    that FSR-2 and FSR-3 are spending: a slow upload during the termination grace
    period is the difference between capturing process state and losing it. The
    tool therefore writes locally at speed, seals, and replicates afterwards.
    """

    def __init__(self, policy: StorePolicy) -> None:
        self.policy = policy
        self.root = Path(policy.local_root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    # ---- package lifecycle ---------------------------------------------

    def create_package(self, acquisition_id: str) -> Path:
        package = self.root / acquisition_id
        (package / ARTEFACT_SUBDIR).mkdir(parents=True, exist_ok=True)
        return package

    @contextmanager
    def artefact_writer(
        self, package: Path, layer: str, filename: str, *, compress: bool | None = None
    ) -> Iterator[tuple[BinaryIO, dict]]:
        """Open an artefact for writing, digesting the plaintext as it is written.

        Yields ``(handle, result)``. After the context exits, ``result`` carries
        ``digest``, ``size_bytes`` (of the plaintext) and ``relative_path``.

        The digest is deliberately taken over the *uncompressed* bytes. Hashing
        the compressed form would make the digest a function of the compressor's
        version and settings, so an investigator re-verifying on a different
        system could see a mismatch where none exists. Hashing the plaintext
        keeps the digest a property of the evidence rather than of its container.
        """
        use_compression = self.policy.compress_artefacts if compress is None else compress
        rel_dir = Path(ARTEFACT_SUBDIR) / layer
        (package / rel_dir).mkdir(parents=True, exist_ok=True)
        name = filename + (".gz" if use_compression else "")
        rel_path = rel_dir / name
        abs_path = package / rel_path

        result: dict = {
            "relative_path": str(rel_path),
            "digest": "",
            "size_bytes": 0,
            "compressed": use_compression,
            "started": utcnow_iso(),
            "completed": "",
        }

        digesting = _DigestingWriter(abs_path, compress=use_compression)
        try:
            yield digesting, result
        finally:
            digest, size = digesting.close()
            result["digest"] = digest
            result["size_bytes"] = size
            result["completed"] = utcnow_iso()

    def write_json_artefact(
        self, package: Path, layer: str, filename: str, payload: object, *, compress: bool | None = None
    ) -> dict:
        """Convenience path for structured artefacts.

        Uses canonical serialisation so that the digest of, for example, a pod
        descriptor is reproducible: re-acquiring an unchanged object yields an
        identical digest, which is what makes digest comparison across
        acquisitions a meaningful change-detection signal.
        """
        data = canonical_json(payload)
        with self.artefact_writer(package, layer, filename, compress=compress) as (handle, result):
            handle.write(data)
        return result

    def copy_stream_artefact(
        self, package: Path, layer: str, filename: str, source: BinaryIO, *, compress: bool | None = None
    ) -> dict:
        with self.artefact_writer(package, layer, filename, compress=compress) as (handle, result):
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                handle.write(chunk)
        return result

    # ---- chaining ------------------------------------------------------

    def read_chain_tip(self) -> tuple[str, int]:
        """Return ``(previous_manifest_digest, next_chain_index)``."""
        tip_path = self.root / CHAIN_TIP_FILENAME
        if not tip_path.is_file():
            return "", 0
        try:
            with open(tip_path, "r", encoding="utf-8") as handle:
                tip = json.load(handle)
            return str(tip.get("manifest_digest", "")), int(tip.get("chain_index", -1)) + 1
        except (OSError, json.JSONDecodeError, ValueError):
            log.error("chain tip unreadable; treating as chain break", exc_info=True)
            return "", 0

    def advance_chain_tip(self, manifest_digest: str, chain_index: int, acquisition_id: str) -> None:
        tip_path = self.root / CHAIN_TIP_FILENAME
        payload = {
            "manifest_digest": manifest_digest,
            "chain_index": chain_index,
            "acquisition_id": acquisition_id,
            "updated": utcnow_iso(),
        }
        tmp = tip_path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        # Atomic replace: a crash mid-update leaves either the old tip or the new
        # one, never a truncated file that would present as a chain break.
        os.replace(tmp, tip_path)

    @contextmanager
    def chain_lock(self) -> Iterator[None]:
        """Serialise chain-tip read-modify-write across concurrent acquisitions.

        Two acquisitions sealing simultaneously could otherwise both read the same
        tip and both claim the same chain index, producing a fork that the
        verifier would report as an index gap.
        """
        with self._lock:
            yield

    # ---- sealing -------------------------------------------------------

    def seal_package(self, package: Path, manifest_body: dict, config_fingerprint: dict) -> Path:
        """Write the manifest and apply write-once protection."""
        with open(package / "config_fingerprint.json", "w", encoding="utf-8") as handle:
            json.dump(config_fingerprint, handle, indent=2, sort_keys=True)

        manifest_path = package / MANIFEST_FILENAME
        tmp = manifest_path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(manifest_body, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, manifest_path)

        if self.policy.set_read_only_after_seal:
            self._make_read_only(package)
        return manifest_path

    def _make_read_only(self, package: Path) -> None:
        """Clear write bits on the sealed package.

        This is a weak preservation measure and is described as such in the
        manifest warnings: a process running as root, which the collector does,
        can restore the write bit. It raises the bar against accidental
        modification but is not a control against a determined insider. Genuine
        write-once requires a storage backend that enforces it, which is why the
        AKS profile uses an Azure Blob immutability policy with a legal hold.
        """
        for path in sorted(package.rglob("*"), reverse=True):
            try:
                mode = path.stat().st_mode
                path.chmod(mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
            except OSError:
                log.warning("could not set read-only on %s", path)

    def preservation_strength(self) -> str:
        """Honest statement of the preservation guarantee actually in force."""
        if self.policy.backend == "azure_blob" and self.policy.azure_container:
            return (
                "object-store immutability policy (write-once-read-many) with legal hold; "
                "deletion and overwrite refused by the storage service"
            )
        if self.policy.set_read_only_after_seal:
            return (
                "filesystem read-only bits set after sealing; advisory only, "
                "reversible by any process with equivalent privilege"
            )
        return "no write-once protection in force"


class _DigestingWriter:
    """File-like object that digests plaintext while writing, optionally gzipped."""

    def __init__(self, path: Path, *, compress: bool) -> None:
        self._raw = open(path, "wb")
        self._compress = compress
        self._sink: BinaryIO
        if compress:
            # mtime=0 so the gzip header is deterministic; otherwise two
            # acquisitions of identical content would produce different files,
            # which complicates deduplication and confuses reviewers comparing
            # packages byte for byte.
            self._sink = gzip.GzipFile(fileobj=self._raw, mode="wb", mtime=0)  # type: ignore[assignment]
        else:
            self._sink = self._raw
        self._digest = __import__("hashlib").sha256()
        self._size = 0
        self._closed = False

    def write(self, data: bytes) -> int:
        if self._closed:
            raise ValueError("write to closed artefact")
        self._digest.update(data)
        self._size += len(data)
        return self._sink.write(data)

    def flush(self) -> None:
        self._sink.flush()

    def close(self) -> tuple[str, int]:
        if self._closed:
            return self._digest.hexdigest(), self._size
        self._closed = True
        try:
            if self._compress:
                self._sink.close()
            self._raw.flush()
            os.fsync(self._raw.fileno())
        finally:
            self._raw.close()
        return self._digest.hexdigest(), self._size

    # Context-manager support so collectors can use `with` if they prefer.
    def __enter__(self) -> "_DigestingWriter":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def artefact_record_from_result(
    name: str,
    layer: str,
    result: dict,
    *,
    collector: str,
    source_description: str,
    acquisition_method: str,
    source_stable: bool | None = None,
    notes: str = "",
    errors: list[str] | None = None,
) -> ArtefactRecord:
    """Build a manifest record from a store write result."""
    return ArtefactRecord(
        name=name,
        layer=layer,
        relative_path=result["relative_path"],
        size_bytes=result["size_bytes"],
        digest=result["digest"],
        collection_started=result["started"],
        collection_completed=result["completed"],
        collector=collector,
        source_description=source_description,
        acquisition_method=acquisition_method,
        source_stable=source_stable,
        notes=notes,
        errors=errors or [],
    )
