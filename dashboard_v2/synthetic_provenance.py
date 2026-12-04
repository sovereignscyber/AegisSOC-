"""Strict, fail-closed provenance for local synthetic Gemini test datasets.

This module never grants eligibility by itself. A runtime verifier must be
constructed by provisioning with an authoritative root, an expected owner, and
read-only permissions. Without that verifier every event is unverified.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

SYNTHETIC_VERIFIED = "synthetic_verified"
PRODUCTION = "production"
UNKNOWN = "unknown"
MIXED = "mixed"
INVALID = "invalid"
CLASSIFICATIONS = frozenset({SYNTHETIC_VERIFIED, PRODUCTION, UNKNOWN, MIXED, INVALID})

DESCRIPTOR_NAME = "descriptor.json"
DESCRIPTOR_SCHEMA = "aegis.synthetic-descriptor.v1"
DESCRIPTOR_CLASSIFICATION = "synthetic"
DESCRIPTOR_KEYS = frozenset({
    "schema", "classification", "dataset_id", "descriptor_version",
    "generator", "created_at", "inventory",
})
GENERATOR_KEYS = frozenset({"identity", "version"})
ITEM_KEYS = frozenset({"event_id", "path", "sha256"})
ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
STAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


class ProvenanceError(ValueError):
    """Sanitized failure code; never carries paths, payloads, or secrets."""

    def __init__(self, code: str):
        self.code = re.sub(r"[^A-Z0-9_]", "", str(code).upper())[:64] or "PROVENANCE_ERROR"
        super().__init__(self.code)


@dataclass(frozen=True)
class InventoryItem:
    event_id: str
    path: str
    sha256: str


@dataclass(frozen=True)
class SyntheticDescriptor:
    dataset_id: str
    descriptor_version: str
    descriptor_id: str
    generator_identity: str
    generator_version: str
    created_at: str
    inventory: tuple[InventoryItem, ...]


@dataclass(frozen=True)
class VerifiedProvenance:
    classification: str = UNKNOWN
    dataset_id: str = ""
    descriptor_id: str = ""
    descriptor_version: str = ""
    fixture_path: str = ""
    event_digest: str = ""
    file_digest: str = ""

    def as_row(self) -> dict:
        return {
            "classification": self.classification,
            "dataset_id": self.dataset_id,
            "descriptor_id": self.descriptor_id,
            "descriptor_version": self.descriptor_version,
            "fixture_path": self.fixture_path,
            "provenance_digest": self.event_digest,
        }

    @classmethod
    def from_row(cls, row) -> "VerifiedProvenance":
        get = row.get if hasattr(row, "get") else lambda key, default=None: row[key]
        return cls(
            classification=str(get("classification", "") or UNKNOWN),
            dataset_id=str(get("dataset_id", "") or ""),
            descriptor_id=str(get("descriptor_id", "") or ""),
            descriptor_version=str(get("descriptor_version", "") or ""),
            fixture_path=str(get("fixture_path", "") or ""),
            event_digest=str(get("provenance_digest", "") or ""),
            file_digest=str(get("file_digest", "") or ""),
        )


def canonical_bytes(payload) -> bytes:
    """One canonical byte encoding shared by provenance and prompt binding."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def canonical_digest(payload) -> str:
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def production_provenance(event_digest: str = "") -> VerifiedProvenance:
    return VerifiedProvenance(PRODUCTION, event_digest=event_digest)


def _valid_digest(value) -> bool:
    return isinstance(value, str) and bool(DIGEST_RE.fullmatch(value))


def _exact_keys(obj, keys, code: str) -> dict:
    if not isinstance(obj, dict) or set(obj) != set(keys):
        raise ProvenanceError(code)
    return obj


def _reject_relative_path(raw) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > 256:
        raise ProvenanceError("INVALID_FIXTURE_PATH")
    if "\\" in raw or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise ProvenanceError("INVALID_FIXTURE_PATH")
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ProvenanceError("INVALID_FIXTURE_PATH")
    return raw


@dataclass(frozen=True)
class _HandleStat:
    mode: int
    identity: tuple
    owner: str
    is_dir: bool
    reparse: bool = False

    @property
    def is_file(self) -> bool:
        return not self.is_dir


class _PosixHandleOps:
    """Open-with-O_NOFOLLOW and read from the same descriptor."""

    def open_root(self, path: Path):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
        try:
            return os.open(path, flags)
        except OSError as exc:
            raise ProvenanceError("PATH_UNRESOLVED") from exc

    def open_child(self, root_handle, parts, *, directory=False):
        flags = os.O_RDONLY | os.O_NOFOLLOW
        if directory:
            flags |= os.O_DIRECTORY
        handle = root_handle
        opened = []
        try:
            for index, part in enumerate(parts):
                part_dir = directory or index < len(parts) - 1
                part_flags = flags | (os.O_DIRECTORY if part_dir else 0)
                handle = os.open(part, part_flags, dir_fd=handle)
                opened.append(handle)
            return handle
        except OSError as exc:
            for fd in opened:
                os.close(fd)
            raise ProvenanceError("PATH_UNRESOLVED") from exc

    def stat(self, handle):
        try:
            return os.fstat(handle)
        except OSError as exc:
            raise ProvenanceError("PATH_UNRESOLVED") from exc

    def identity(self, info) -> tuple:
        return (info.st_dev, info.st_ino)

    def owner(self, info) -> str:
        return str(info.st_uid)

    def is_dir(self, info) -> bool:
        return stat.S_ISDIR(info.st_mode)

    def is_file(self, info) -> bool:
        return stat.S_ISREG(info.st_mode)

    def is_reparse(self, info) -> bool:
        return bool(getattr(stat, "S_ISLNK", lambda mode: False)(info.st_mode))

    def read(self, handle, limit: int) -> bytes:
        chunks, total = [], 0
        while total <= limit:
            try:
                chunk = os.read(handle, min(65536, limit - total + 1))
            except OSError as exc:
                raise ProvenanceError("READ_FAILED") from exc
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)

    def close(self, handle) -> None:
        with contextlib.suppress(OSError):
            os.close(handle)


# Windows has no O_NOFOLLOW/O_DIRECTORY here and no tested handle-bound ACL
# guarantee; leave the table empty so every verification fails closed there.
_HANDLE_OPS = (_PosixHandleOps()
               if os.name != "nt" and hasattr(os, "O_NOFOLLOW")
               and hasattr(os, "O_DIRECTORY") else None)


def _handle_ops():
    if _HANDLE_OPS is None:
        code = ("WINDOWS_HANDLE_GUARANTEE_UNAVAILABLE" if os.name == "nt"
                else "HANDLE_GUARANTEE_UNAVAILABLE")
        raise ProvenanceError(code)
    return _HANDLE_OPS


def _check_handle(ops, info, display: Path, expected_owner: str,
                  permission_checker, *, directory: bool) -> None:
    if not isinstance(expected_owner, str) or not expected_owner:
        raise ProvenanceError("OWNER_UNAVAILABLE")
    if ops.is_reparse(info):
        raise ProvenanceError("REPARSE_POINT")
    if directory and not ops.is_dir(info):
        raise ProvenanceError("NOT_A_DIRECTORY")
    if not directory and not ops.is_file(info):
        raise ProvenanceError("NOT_A_FILE")
    if info.mode & 0o222:
        raise ProvenanceError("TRUSTED_PATH_WRITABLE")
    if ops.owner(info) != expected_owner:
        raise ProvenanceError("OWNER_MISMATCH")
    if permission_checker is not None:
        try:
            permission_checker(display, expected_owner)
        except ProvenanceError:
            raise
        except Exception as exc:
            raise ProvenanceError("PERMISSION_UNAVAILABLE") from exc


def parse_descriptor(raw: bytes) -> SyntheticDescriptor:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ProvenanceError("MALFORMED_DESCRIPTOR") from exc
    data = _exact_keys(data, DESCRIPTOR_KEYS, "UNKNOWN_DESCRIPTOR_FIELD")
    if data["schema"] != DESCRIPTOR_SCHEMA:
        raise ProvenanceError("DESCRIPTOR_SCHEMA")
    if data["classification"] != DESCRIPTOR_CLASSIFICATION:
        raise ProvenanceError("DESCRIPTOR_CLASSIFICATION")
    if not isinstance(data["dataset_id"], str) or not ID_RE.fullmatch(data["dataset_id"]):
        raise ProvenanceError("INVALID_IDENTIFIER")
    if not isinstance(data["descriptor_version"], str) \
            or not VERSION_RE.fullmatch(data["descriptor_version"]):
        raise ProvenanceError("INVALID_IDENTIFIER")
    generator = _exact_keys(data["generator"], GENERATOR_KEYS, "UNKNOWN_GENERATOR_FIELD")
    for key in ("identity", "version"):
        if not isinstance(generator[key], str) or not VERSION_RE.fullmatch(generator[key]):
            raise ProvenanceError("INVALID_GENERATOR")
    if not isinstance(data["created_at"], str) or not STAMP_RE.fullmatch(data["created_at"]):
        raise ProvenanceError("INVALID_CREATED_AT")
    inventory = data["inventory"]
    if not isinstance(inventory, list) or not inventory:
        raise ProvenanceError("EMPTY_INVENTORY")
    items: list[InventoryItem] = []
    seen_events, seen_paths, seen_digests = set(), set(), set()
    for entry in inventory:
        entry = _exact_keys(entry, ITEM_KEYS, "UNKNOWN_INVENTORY_FIELD")
        event_id, path, digest = entry["event_id"], entry["path"], entry["sha256"]
        if not isinstance(event_id, str) or not ID_RE.fullmatch(event_id):
            raise ProvenanceError("INVALID_EVENT_ID")
        path = _reject_relative_path(path)
        if not _valid_digest(digest):
            raise ProvenanceError("INVALID_DIGEST")
        if event_id in seen_events or path in seen_paths or digest in seen_digests:
            raise ProvenanceError("DUPLICATE_INVENTORY_ENTRY")
        seen_events.add(event_id)
        seen_paths.add(path)
        seen_digests.add(digest)
        items.append(InventoryItem(event_id, path, digest))
    return SyntheticDescriptor(
        dataset_id=data["dataset_id"], descriptor_version=data["descriptor_version"],
        descriptor_id=hashlib.sha256(raw).hexdigest(),
        generator_identity=generator["identity"], generator_version=generator["version"],
        created_at=data["created_at"], inventory=tuple(items))


class SyntheticRootVerifier:
    """Verifies events against one provisioned, read-only synthetic root."""

    def __init__(self, root: str | Path, *, expected_owner: str,
                 forbidden_roots=(), permission_checker=None):
        self.root = Path(root)
        self.expected_owner = expected_owner
        self.forbidden_roots = tuple(Path(path) for path in forbidden_roots)
        self.permission_checker = permission_checker

    def _root(self, stack):
        ops = _handle_ops()
        handle = ops.open_root(self.root)
        stack.callback(ops.close, handle)
        info = ops.stat(handle)
        _check_handle(ops, info, self.root, self.expected_owner,
                      self.permission_checker, directory=True)
        identity = ops.identity(info)
        resolved = Path(os.path.realpath(str(self.root)))
        for forbidden in self.forbidden_roots:
            blocked = Path(os.path.realpath(str(forbidden)))
            if resolved == blocked or blocked in resolved.parents:
                raise ProvenanceError("ROOT_FORBIDDEN")
            try:
                forbidden_stat = os.stat(blocked)
            except OSError:
                continue
            if identity == (forbidden_stat.st_dev, forbidden_stat.st_ino):
                raise ProvenanceError("ROOT_FORBIDDEN")
        return ops, handle

    def _open_checked(self, ops, root_handle, stack, relative, *, directory=False):
        parts = _reject_relative_path(relative).split("/")
        handle = ops.open_child(root_handle, parts, directory=directory)
        stack.callback(ops.close, handle)
        info = ops.stat(handle)
        _check_handle(ops, info, self.root.joinpath(*parts), self.expected_owner,
                      self.permission_checker, directory=directory)
        return handle

    def _descriptor(self, ops, root_handle, stack) -> SyntheticDescriptor:
        handle = self._open_checked(ops, root_handle, stack, DESCRIPTOR_NAME)
        raw = ops.read(handle, 65537)
        if not raw or len(raw) > 65536:
            raise ProvenanceError("MALFORMED_DESCRIPTOR")
        return parse_descriptor(raw)

    def verify_event(self, payload: dict) -> VerifiedProvenance:
        if not isinstance(payload, dict):
            raise ProvenanceError("INVALID_PAYLOAD")
        with contextlib.ExitStack() as stack:
            ops, root_handle = self._root(stack)
            descriptor = self._descriptor(ops, root_handle, stack)
            event_id = str(payload.get("event_id") or "")
            item = next((row for row in descriptor.inventory
                         if row.event_id == event_id), None)
            if item is None:
                raise ProvenanceError("UNLISTED_EVENT")
            handle = self._open_checked(ops, root_handle, stack, item.path)
            raw = ops.read(handle, (4 << 20) + 1)
            if not raw or len(raw) > (4 << 20):
                raise ProvenanceError("INVALID_FIXTURE")
            if hashlib.sha256(raw).hexdigest() != item.sha256:
                raise ProvenanceError("FIXTURE_DIGEST_MISMATCH")
            try:
                event = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise ProvenanceError("MALFORMED_FIXTURE") from exc
            if not isinstance(event, dict) or str(event.get("event_id") or "") != event_id:
                raise ProvenanceError("EVENT_ID_MISMATCH")
            event_digest = canonical_digest(event)
            if event_digest != canonical_digest(payload):
                raise ProvenanceError("EVENT_DIGEST_MISMATCH")
            return VerifiedProvenance(
                classification=SYNTHETIC_VERIFIED, dataset_id=descriptor.dataset_id,
                descriptor_id=descriptor.descriptor_id,
                descriptor_version=descriptor.descriptor_version,
                fixture_path=item.path, event_digest=event_digest,
                file_digest=item.sha256)

    def verify_batch(self, payloads) -> list[VerifiedProvenance]:
        payloads = list(payloads)
        if not payloads:
            raise ProvenanceError("EMPTY_BATCH")
        results = [self.verify_event(payload) for payload in payloads]
        identity = {(row.dataset_id, row.descriptor_id, row.descriptor_version)
                    for row in results}
        if len(identity) != 1:
            raise ProvenanceError("MIXED_DATASETS")
        return results


def normalize_provenance_row(row) -> dict:
    """Reject impossible/malformed durable provenance without upgrading it."""
    result = dict(row)
    classification = str(result.get("classification") or UNKNOWN)
    if classification not in CLASSIFICATIONS:
        classification = INVALID
    if classification == SYNTHETIC_VERIFIED:
        required = (result.get("dataset_id"), result.get("descriptor_id"),
                    result.get("descriptor_version"), result.get("fixture_path"),
                    result.get("provenance_digest"))
        if not all(isinstance(value, str) and value for value in required):
            classification = INVALID
        elif not ID_RE.fullmatch(str(result["dataset_id"])) \
                or not ID_RE.fullmatch(str(result["descriptor_id"])) \
                or not VERSION_RE.fullmatch(str(result["descriptor_version"])):
            classification = INVALID
        else:
            try:
                _reject_relative_path(result["fixture_path"])
            except ProvenanceError:
                classification = INVALID
            if not _valid_digest(result.get("provenance_digest")):
                classification = INVALID
    result["classification"] = classification
    return result
