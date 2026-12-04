"""Focused local-only tests for G4-B.1 trusted synthetic provenance."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engines"))
sys.path.insert(0, str(ROOT))

import ai_provider  # noqa: E402
import incident_analysis as ia  # noqa: E402
from soc_chatbot import OfflineProvider as WorkerOfflineProvider  # noqa: E402
from dashboard_v2.ai_worker import AIL1Worker, AIQueue, ProductionProvenanceVerifier  # noqa: E402
from dashboard_v2.data import DataReader  # noqa: E402
from dashboard_v2.service import AnalysisDeliveryStore, V2SocService  # noqa: E402
from dashboard_v2.synthetic_provenance import (  # noqa: E402
    DESCRIPTOR_SCHEMA, INVALID, PRODUCTION, SYNTHETIC_VERIFIED, UNKNOWN,
    ProvenanceError, SyntheticRootVerifier, VerifiedProvenance, _HandleStat,
    canonical_bytes, canonical_digest, parse_descriptor,
)

OWNER = "provisioning-identity"
_TRUSTED_GEMINI_CLASS = ai_provider.GeminiProvider
_TRUSTED_INIT = _TRUSTED_GEMINI_CLASS.__init__
_REAL_FROM_DESCRIPTOR = ai_provider.provider_from_descriptor


def _allow(_path, _owner):
    return None


class _FakeHandleOps:
    """Test-only handle table; it does not prove Windows ACL security."""

    def __init__(self, owner=OWNER):
        self.owner_value = owner
        self.paths = {}
        self.infos = {}
        self.data = {}
        self.reparse_paths = set()
        self.swap_after_open = None
        self._next = 0

    def _register(self, path: Path, *, directory: bool):
        if not path.exists():
            raise OSError("missing path")
        stat_result = os.stat(path)
        handle = self._next
        self._next += 1
        self.paths[handle] = path
        self.infos[handle] = _HandleStat(
            mode=0o555 if directory else 0o444,
            identity=(stat_result.st_dev, stat_result.st_ino),
            owner=self.owner_value, is_dir=directory,
            reparse=path in self.reparse_paths)
        if not directory:
            with open(path, "rb") as stream:
                self.data[handle] = stream.read()
            if self.swap_after_open and self.swap_after_open[0] == path:
                self.swap_after_open[1](path)
        return handle

    def open_root(self, path: Path):
        return self._register(path, directory=True)

    def open_child(self, root_handle, parts, *, directory=False):
        target = self.paths[root_handle].joinpath(*parts)
        if target.is_symlink():
            raise OSError("symlink refused")
        return self._register(target, directory=directory)

    def stat(self, handle):
        return self.infos[handle]

    def identity(self, info):
        return info.identity

    def owner(self, info):
        return info.owner

    def is_dir(self, info):
        return info.is_dir

    def is_file(self, info):
        return info.is_file

    def is_reparse(self, info):
        return info.reparse

    def read(self, handle, limit):
        return self.data[handle][:limit]

    def close(self, handle):
        return None


def _install_fake_handles(testcase):
    fake = _FakeHandleOps()
    patcher = patch("dashboard_v2.synthetic_provenance._HANDLE_OPS", fake)
    patcher.start()
    testcase.addCleanup(patcher.stop)
    return fake


def _payload(event_id="evt-syn-1", level=12):
    return {
        "schema": "aegis.alert.v3", "event_id": event_id,
        "incident_key": f"100001::host-a::{event_id}",
        "forwarded_at": "2026-11-30T12:00:00Z", "source": "wazuh",
        "manager": "wazuh-manager",
        "agent": {"name": "host-a", "id": "001", "ip": "198.51.100.5"},
        "rule": {"level": level, "id": "100001", "description": "Brute force login",
                 "groups": ["authentication"]},
        "severity": {"level": level, "label": "critical"},
        "timestamps": {"detected": "2026-11-30T11:59:00Z"},
        "asset": {"source": {"ip": "198.51.100.5"}, "target": {"ip": "198.51.100.2"}},
        "mitre": {"technique_ids": ["T1110"]},
        "timestamp": "2026-11-30T11:59:00Z",
        "data": {"srcip": "198.51.100.5", "dstuser": "root"},
        "full_log": "failed password for root",
        "indicators": {"ip": ["198.51.100.5"]},
    }


def _descriptor(payload, *, dataset="synthetic-dataset", version="v1",
                fixture_path="fixtures/event.json"):
    digest = hashlib.sha256(json.dumps(
        payload, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    return {
        "schema": DESCRIPTOR_SCHEMA, "classification": "synthetic",
        "dataset_id": dataset, "descriptor_version": version,
        "generator": {"identity": "provisioning", "version": "1.0"},
        "created_at": "2026-11-30T12:00:00Z",
        "inventory": [{"event_id": payload["event_id"], "path": fixture_path,
                       "sha256": digest}],
    }


def _descriptor_bytes(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _make_root(base, payload=None):
    payload = payload or _payload()
    root = base / "trusted-root"
    fixture = root / "fixtures" / "event.json"
    fixture.parent.mkdir(parents=True, exist_ok=True)
    fixture.write_bytes(_descriptor_bytes(payload))
    data = _descriptor(payload)
    (root / "descriptor.json").write_bytes(_descriptor_bytes(data))
    verifier = SyntheticRootVerifier(root, expected_owner=OWNER,
                                     permission_checker=_allow)
    return root, payload, verifier, _descriptor_bytes(data)


def _make_batch_root(base, payloads):
    root = base / "trusted-root"
    inventory = []
    for payload in payloads:
        rel = f"fixtures/{payload['event_id']}.json"
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(_descriptor_bytes(payload))
        inventory.append({"event_id": payload["event_id"], "path": rel,
                          "sha256": canonical_digest(payload)})
    descriptor = {
        "schema": DESCRIPTOR_SCHEMA, "classification": "synthetic",
        "dataset_id": "synthetic-dataset", "descriptor_version": "v1",
        "generator": {"identity": "provisioning", "version": "1.0"},
        "created_at": "2026-11-30T12:00:00Z", "inventory": inventory,
    }
    (root / "descriptor.json").write_bytes(_descriptor_bytes(descriptor))
    verifier = SyntheticRootVerifier(root, expected_owner=OWNER,
                                     permission_checker=_allow)
    return root, verifier


def _linked_payloads(primary_id="evt-evidence-primary", *, related_count=1):
    primary = _payload(primary_id)
    related_ids = [f"{primary_id}-related-{index + 1}"
                   for index in range(related_count)]
    primary["correlation"] = {"related_event_ids": list(related_ids)}
    related = []
    for index, event_id in enumerate(related_ids):
        stamp = f"2026-11-30T12:00:0{index + 5}Z"
        item = _payload(event_id)
        item["incident_key"] = primary["incident_key"]
        item["timestamp"] = stamp
        item["forwarded_at"] = stamp
        item["timestamps"]["detected"] = stamp
        item["correlation"] = {"related_event_ids": [primary_id]}
        related.append(item)
    return primary, related


def _enqueue_verified(worker, service, verifier, payloads):
    proofs = verifier.verify_batch(payloads)
    for payload, proof in zip(payloads, proofs):
        digest = canonical_digest(payload)
        service.delivery.accept(payload["event_id"], payload.get("incident_key"),
                                digest, proof)
        worker.enqueue(payload, provenance=proof)
    return proofs


def _trusted_provider(*, key="synthetic-test-key", model=ai_provider.GEMINI_MODEL,
                      fake_transport=True):
    """Real trusted type; by default only the completion transport is faked."""
    provider = object.__new__(_TRUSTED_GEMINI_CLASS)
    _TRUSTED_INIT(provider, key=key, model=model)
    provider.calls = 0
    if fake_transport:
        def complete(system, user, *, timeout_s=None):
            provider.calls += 1
            return ai_provider.ProviderResult("ok", provider.provider, provider.model, 0)

        provider.complete = complete
    return provider


class _FakeResponse:
    status = 200

    def __init__(self, body: bytes):
        self.body = body

    def read(self, _limit):
        body, self.body = self.body, b""
        return body


class _FakeHTTPSConnection:
    """Captures exact HTTP bodies; never opens a socket."""

    def __init__(self, *args, **kwargs):
        self.requests = []

    def request(self, method, path, *, body, headers):
        self.requests.append((method, path, body, headers))

    def getresponse(self):
        return _FakeResponse(b'{"choices":[{"message":{"content":"{}"}}]}')

    def close(self):
        return None


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.fake_handles = _install_fake_handles(self)

    def test_valid_descriptor_and_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, payload, verifier, raw = _make_root(Path(tmp))
            proof = verifier.verify_event(payload)
            self.assertEqual(proof.classification, SYNTHETIC_VERIFIED)
            self.assertEqual(proof.dataset_id, "synthetic-dataset")
            self.assertEqual(proof.descriptor_id,
                             hashlib.sha256(raw).hexdigest())
            self.assertEqual(proof.fixture_path, "fixtures/event.json")
            self.assertEqual(proof.event_digest, canonical_digest(payload))

    def test_descriptor_schema_rejects_bad_shapes(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, payload, _, raw = _make_root(Path(tmp))
            base = json.loads(raw)
            cases = {}
            unknown = dict(base, extra="nope")
            cases["unknown_field"] = _descriptor_bytes(unknown)
            cases["malformed"] = b"{"
            no_class = dict(base, classification="production")
            cases["not_synthetic"] = _descriptor_bytes(no_class)
            empty = dict(base, inventory=[])
            cases["empty_inventory"] = _descriptor_bytes(empty)
            dupe = dict(base, inventory=[base["inventory"][0], base["inventory"][0]])
            cases["duplicate"] = _descriptor_bytes(dupe)
            no_digest = dict(base, inventory=[{"event_id": payload["event_id"],
                                               "path": "fixtures/event.json"}])
            cases["missing_digest"] = _descriptor_bytes(no_digest)
            traversal = dict(base, inventory=[{"event_id": payload["event_id"],
                                               "path": "../outside.json",
                                               "sha256": base["inventory"][0]["sha256"]}])
            cases["traversal"] = _descriptor_bytes(traversal)
            for name, raw_case in cases.items():
                with self.subTest(case=name):
                    with self.assertRaises(ProvenanceError):
                        parse_descriptor(raw_case)

    def test_modified_fixture_and_payload_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, payload, verifier, _ = _make_root(Path(tmp))
            fixture = root / "fixtures" / "event.json"
            fixture.write_bytes(_descriptor_bytes(_payload("evt-other")))
            with self.assertRaises(ProvenanceError) as ctx:
                verifier.verify_event(payload)
            self.assertEqual(ctx.exception.code, "FIXTURE_DIGEST_MISMATCH")

            _, payload2, verifier2, _ = _make_root(Path(tmp) / "second")
            spoof = dict(payload2, classification="synthetic")
            with self.assertRaises(ProvenanceError) as ctx:
                verifier2.verify_event(spoof)
            self.assertEqual(ctx.exception.code, "EVENT_DIGEST_MISMATCH")

    def test_reparse_point_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, payload, verifier, _ = _make_root(Path(tmp))
            self.fake_handles.reparse_paths.add(root / "fixtures" / "event.json")
            with self.assertRaises(ProvenanceError) as ctx:
                verifier.verify_event(payload)
            self.assertEqual(ctx.exception.code, "REPARSE_POINT")

    def test_verification_reads_from_handles_not_pathnames(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, payload, verifier, _ = _make_root(Path(tmp))

            def replace(target):
                target.write_bytes(_descriptor_bytes(_payload("evt-replaced")))

            self.fake_handles.swap_after_open = (root / "fixtures" / "event.json",
                                                replace)
            with patch.object(Path, "read_bytes",
                              side_effect=AssertionError("pathname read used")):
                proof = verifier.verify_event(payload)
            self.assertEqual(proof.event_digest, canonical_digest(payload))
            self.assertEqual((root / "fixtures" / "event.json").read_bytes(),
                             _descriptor_bytes(_payload("evt-replaced")))

    def test_windows_without_handle_acl_guarantee_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, payload, verifier, _ = _make_root(Path(tmp))
            with patch("dashboard_v2.synthetic_provenance._HANDLE_OPS", None), \
                    patch("dashboard_v2.synthetic_provenance.os.name", "nt"):
                with self.assertRaises(ProvenanceError) as ctx:
                    verifier.verify_event(payload)
            self.assertEqual(ctx.exception.code,
                             "WINDOWS_HANDLE_GUARANTEE_UNAVAILABLE")

    def test_permission_failures_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _, payload, _, _ = _make_root(base)
            root = base / "trusted-root"
            cases = (
                ("writable", ProvenanceError("TRUSTED_PATH_WRITABLE"),
                 "TRUSTED_PATH_WRITABLE"),
                ("wrong_owner", ProvenanceError("OWNER_MISMATCH"), "OWNER_MISMATCH"),
                ("unavailable", OSError("permission api unavailable"),
                 "PERMISSION_UNAVAILABLE"),
            )
            for name, exc, code in cases:
                with self.subTest(case=name):
                    verifier = SyntheticRootVerifier(
                        root, expected_owner=OWNER,
                        permission_checker=MagicMock(side_effect=exc))
                    with self.assertRaises(ProvenanceError) as ctx:
                        verifier.verify_event(payload)
                    self.assertEqual(ctx.exception.code, code)

    def test_root_inside_forbidden_data_root_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _, payload, _, _ = _make_root(base)
            verifier = SyntheticRootVerifier(
                base / "trusted-root", expected_owner=OWNER,
                permission_checker=_allow, forbidden_roots=[base])
            with self.assertRaises(ProvenanceError) as ctx:
                verifier.verify_event(payload)
            self.assertEqual(ctx.exception.code, "ROOT_FORBIDDEN")


class MigrationTests(unittest.TestCase):
    def test_queue_migration_is_additive_and_keeps_history_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "ai-l1.db"
            conn = sqlite3.connect(str(db))
            conn.execute(
                "CREATE TABLE jobs (event_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL,"
                " payload_sha256 TEXT NOT NULL, status TEXT NOT NULL,"
                " attempts INTEGER NOT NULL DEFAULT 0, run_after REAL NOT NULL,"
                " lease_until REAL NOT NULL DEFAULT 0, created_at TEXT NOT NULL,"
                " updated_at TEXT NOT NULL, level INTEGER NOT NULL,"
                " severity TEXT NOT NULL)")
            conn.execute(
                "INSERT INTO jobs (event_id,payload_json,payload_sha256,status,run_after,"
                "created_at,updated_at,level,severity) VALUES (?,?,?,?,?,?,?,?,?)",
                ("evt-old", '{"event_id":"evt-old"}', "a" * 64, "completed", 0,
                 "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", 12, "critical"))
            conn.commit()
            conn.close()

            for _ in range(2):
                queue = AIQueue(root)
                row = queue.get("evt-old")
                self.assertEqual(row["classification"], UNKNOWN)
                self.assertEqual(row["payload_sha256"], "a" * 64)
                self.assertEqual(queue._conn.execute(
                    "PRAGMA user_version").fetchone()[0], 2)
                queue.close()

    def test_delivery_migration_is_additive_and_keeps_history_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "ai-delivery.db"
            conn = sqlite3.connect(str(db))
            conn.execute(
                "CREATE TABLE analysis_delivery (event_id TEXT PRIMARY KEY,"
                " incident_key TEXT, payload_sha256 TEXT NOT NULL,"
                " analysis_status TEXT NOT NULL DEFAULT 'pending',"
                " attempt_count INTEGER NOT NULL DEFAULT 0,"
                " created_at TEXT NOT NULL, updated_at TEXT NOT NULL,"
                " last_attempt_at TEXT, next_retry_at REAL NOT NULL DEFAULT 0,"
                " last_error_code TEXT, analysis_job_id TEXT)")
            conn.execute(
                "INSERT INTO analysis_delivery (event_id,payload_sha256,created_at,"
                "updated_at) VALUES (?,?,?,?)",
                ("evt-old", "b" * 64, "2026-01-01T00:00:00Z",
                 "2026-01-01T00:00:00Z"))
            conn.commit()
            conn.close()

            for _ in range(2):
                store = AnalysisDeliveryStore(root)
                row = store.get("evt-old")
                self.assertEqual(row["classification"], UNKNOWN)
                self.assertEqual(row["payload_sha256"], "b" * 64)
                with store._db() as conn:
                    self.assertEqual(conn.execute(
                        "PRAGMA user_version").fetchone()[0], 2)
                store.close()


class QueueAndReconcileTests(unittest.TestCase):
    def setUp(self):
        self.fake_handles = _install_fake_handles(self)
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.runtime = self.base / "runtime"
        self.runtime.mkdir()
        self.root, self.payload, self.verifier, _ = _make_root(self.base)
        self.proof = self.verifier.verify_event(self.payload)
        self.digest = canonical_digest(self.payload)
        self.env = patch.dict(os.environ, {
            "AEGIS_SOC_USERS": "{}", "AEGIS_V2_USERS": "{}",
            "AEGIS_LLM_PROVIDER": "gemini",
            "AEGIS_LLM_MODEL": ai_provider.GEMINI_MODEL,
            "GEMINI_API_KEY": "synthetic-test-key",
        }, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def test_provenance_survives_persistence_and_recovery(self):
        queue = AIQueue(self.runtime)
        self.assertTrue(queue.enqueue(self.payload, provenance=self.proof))
        queue.close()
        queue = AIQueue(self.runtime)
        row = queue.get(self.payload["event_id"])
        self.assertEqual(row["classification"], SYNTHETIC_VERIFIED)
        self.assertEqual(row["dataset_id"], self.proof.dataset_id)
        self.assertEqual(row["descriptor_id"], self.proof.descriptor_id)
        self.assertEqual(row["provenance_digest"], self.digest)
        self.assertIsNotNone(queue.claim())
        self.assertEqual(queue.recover(), 1)
        row = queue.get(self.payload["event_id"])
        self.assertEqual(row["classification"], SYNTHETIC_VERIFIED)
        queue.close()

    def test_reconcile_adopts_then_rejects_modified_fixture(self):
        service = V2SocService(self.runtime)
        (self.runtime / "v2" / "ingest.jsonl").write_text(
            json.dumps(self.payload) + "\n", encoding="utf-8")
        service.delivery.accept(self.payload["event_id"],
                                self.payload.get("incident_key"),
                                self.digest, self.proof)
        worker = AIL1Worker(service, DataReader(self.runtime),
                            provenance_verifier=self.verifier, poll_s=1000)
        try:
            outcome = worker.reconcile()
            self.assertEqual(outcome["enqueued"], 1)
            row = worker.queue.get(self.payload["event_id"])
            self.assertEqual(row["classification"], SYNTHETIC_VERIFIED)
            (self.root / "fixtures" / "event.json").write_bytes(
                _descriptor_bytes(_payload("evt-changed")))
            with service.delivery._db() as conn:
                conn.execute(
                    "UPDATE analysis_delivery SET analysis_status='pending',"
                    " next_retry_at=0 WHERE event_id=?", (self.payload["event_id"],))
            second = worker.reconcile()
            self.assertEqual(second["conflicts"], 1)
            self.assertEqual(service.delivery.get(
                self.payload["event_id"])["analysis_status"], "permanent_failure")
        finally:
            worker.close()

    def test_reconcile_rejects_conflicting_and_missing_provenance(self):
        service = V2SocService(self.runtime)
        (self.runtime / "v2" / "ingest.jsonl").write_text(
            json.dumps(self.payload) + "\n", encoding="utf-8")
        event_id = self.payload["event_id"]
        service.delivery.accept(event_id, self.payload.get("incident_key"),
                                self.digest)
        worker = AIL1Worker(service, DataReader(self.runtime),
                            provenance_verifier=self.verifier, poll_s=1000)
        try:
            worker.enqueue(self.payload, provenance=self.proof)
            outcome = worker.reconcile()
            self.assertEqual(outcome["conflicts"], 1)
            self.assertEqual(service.delivery.get(event_id)["last_error_code"],
                             "PROVENANCE_CONFLICT")
        finally:
            worker.close()

        other = self.runtime / "second"
        other.mkdir()
        service2 = V2SocService(other)
        (other / "v2" / "ingest.jsonl").write_text(
            json.dumps(self.payload) + "\n", encoding="utf-8")
        service2.delivery.accept(event_id, self.payload.get("incident_key"),
                                 self.digest, self.proof)
        worker2 = AIL1Worker(service2, DataReader(other), poll_s=1000)
        try:
            self.assertEqual(worker2.reconcile()["conflicts"], 1)
        finally:
            worker2.close()


class ProviderGateTests(unittest.TestCase):
    def setUp(self):
        self.fake_handles = _install_fake_handles(self)
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.runtime = self.base / "runtime"
        self.runtime.mkdir()
        self.root, self.payload, self.verifier, _ = _make_root(self.base)
        self.proof = self.verifier.verify_event(self.payload)
        self.digest = canonical_digest(self.payload)
        self.env = patch.dict(os.environ, {
            "AEGIS_SOC_USERS": "{}", "AEGIS_V2_USERS": "{}",
            "AEGIS_LLM_PROVIDER": "gemini",
            "AEGIS_LLM_MODEL": ai_provider.GEMINI_MODEL,
            "GEMINI_API_KEY": "synthetic-test-key",
        }, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.blockers = {
            "factory": patch("dashboard_v2.ai_worker._analysis_provider",
                             MagicMock(), create=True),
            "from_env": patch.object(ai_provider, "from_env", MagicMock()),
            "descriptor_factory": patch.object(
                ai_provider, "provider_from_descriptor",
                MagicMock(wraps=_REAL_FROM_DESCRIPTOR)),
            "constructor": patch.object(
                _TRUSTED_GEMINI_CLASS, "__init__",
                MagicMock(side_effect=AssertionError("GeminiProvider must not be built"))),
            "https": patch("http.client.HTTPSConnection", MagicMock()),
            "http": patch("http.client.HTTPConnection", MagicMock()),
            "urlopen": patch("urllib.request.urlopen", MagicMock()),
            "socket": patch("socket.create_connection", MagicMock()),
        }
        for blocker in self.blockers.values():
            blocker.start()
            self.addCleanup(blocker.stop)

    def tearDown(self):
        self.tmp.cleanup()

    @contextmanager
    def _worker(self, *, provider, live_allowed=True, verifier=None,
                allow_production=False):
        service = V2SocService(self.runtime)
        if verifier is None:
            observed = self.verifier
        elif verifier is False:
            observed = None
        else:
            observed = verifier
        worker = AIL1Worker(service, DataReader(self.runtime), provider=provider,
                            live_allowed=live_allowed,
                            provenance_verifier=observed,
                            allow_production=allow_production, poll_s=1000)
        try:
            yield worker, service
        finally:
            worker.close()

    def _enqueue(self, worker, service, payload=None, binding=None):
        payload = payload or self.payload
        digest = canonical_digest(payload)
        binding = binding or self.proof
        service.delivery.accept(payload["event_id"],
                                payload.get("incident_key"), digest, binding)
        worker.enqueue(payload, provenance=binding)

    def _assert_no_provider_activity(self, provider):
        for key in ("factory", "from_env", "descriptor_factory", "constructor",
                    "https", "http", "urlopen", "socket"):
            self.assertEqual(self.blockers[key].new.call_count, 0, key)
        self.assertEqual(provider.calls, 0)

    def _process(self, worker, provider):
        with patch("dashboard_v2.ai_worker.ia.analyse",
                   side_effect=lambda incident, evidence, *, provider, **kwargs:
                   provider.complete("system", "user")) as analyse:
            worker.process_once()
        return analyse

    def test_valid_synthetic_dataset_passes_full_gate(self):
        provider = _trusted_provider()
        with self._worker(provider=provider) as (worker, service):
            self._enqueue(worker, service)
            analyse = self._process(worker, provider)
            analyse.assert_called_once()
            self.assertEqual(provider.calls, 1)
            for key in ("factory", "from_env", "descriptor_factory", "constructor",
                        "https", "http", "urlopen", "socket"):
                self.assertEqual(self.blockers[key].new.call_count, 0, key)

    def test_unauthorized_worker_never_constructs_or_invokes_provider(self):
        provider = _trusted_provider()
        with self._worker(provider=provider, live_allowed=False) as (worker, service):
            self._enqueue(worker, service)
            self._process(worker, provider)
            self._assert_no_provider_activity(provider)

    def test_missing_verifier_and_non_gemini_identity_are_rejected(self):
        provider = _trusted_provider()
        with self._worker(provider=provider, verifier=False) as (worker, service):
            self._enqueue(worker, service)
            self._process(worker, provider)
            self._assert_no_provider_activity(provider)
        bad = _trusted_provider()
        bad.provider = "fake"
        with self._worker(provider=bad) as (worker, service):
            self._enqueue(worker, service)
            self._process(worker, bad)
            self._assert_no_provider_activity(bad)

    def test_production_unknown_and_spoofed_payloads_are_rejected(self):
        provider = _trusted_provider()
        cases = (
            ("production", None, VerifiedProvenance(
                PRODUCTION, event_digest=self.digest)),
            ("unknown", None, VerifiedProvenance(
                UNKNOWN, event_digest=self.digest)),
            ("spoof", dict(self.payload, classification="synthetic"), self.proof),
        )
        for name, payload, binding in cases:
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    runtime = Path(tmp)
                    service = V2SocService(runtime)
                    worker = AIL1Worker(service, DataReader(runtime),
                                        provider=provider, live_allowed=True,
                                        provenance_verifier=self.verifier, poll_s=1000)
                    try:
                        self._enqueue(worker, service, payload=payload, binding=binding)
                        self._process(worker, provider)
                        self._assert_no_provider_activity(provider)
                    finally:
                        worker.close()

    def test_production_payload_requires_explicit_opt_in(self):
        provider = _trusted_provider()
        row = dict(VerifiedProvenance(PRODUCTION, event_digest=self.digest).as_row())
        for allow, expected in ((False, False), (True, True)):
            with self.subTest(allow_production=allow):
                with self._worker(provider=provider,
                                  verifier=ProductionProvenanceVerifier(),
                                  allow_production=allow) as (worker, _):
                    allowed, reasons, descriptor = worker._authorize_provider(
                        [row], [self.payload])
                    self.assertEqual(allowed, expected, reasons)
                    if expected:
                        self.assertIsNotNone(descriptor)
                    self._assert_no_provider_activity(provider)

    def test_descriptor_identity_version_and_mixed_batches_are_rejected(self):
        provider = _trusted_provider()
        row = dict(self.proof.as_row())
        for name, changes in (
            ("descriptor_id", {"descriptor_id": "f" * 64}),
            ("descriptor_version", {"descriptor_version": "v2"}),
        ):
            with self.subTest(case=name):
                changed = dict(row, **changes)
                with self._worker(provider=provider) as (worker, _):
                    allowed, reasons, _ = worker._authorize_provider(
                        [changed], [self.payload])
                    self.assertFalse(allowed)
                    self.assertIn("PROVENANCE_MISMATCH", reasons)
                    self._assert_no_provider_activity(provider)
        production = dict(row, classification=PRODUCTION, dataset_id="",
                          descriptor_id="", descriptor_version="", fixture_path="",
                          provenance_digest=self.digest)
        with self._worker(provider=provider) as (worker, _):
            allowed, reasons, _ = worker._authorize_provider(
                [row, production], [self.payload, self.payload])
            self.assertFalse(allowed)
            self.assertTrue(reasons)
            self._assert_no_provider_activity(provider)

    def test_model_allowlist_is_enforced_before_provider(self):
        provider = _trusted_provider()
        provider._model = "gemini-flash-lite-latest"
        with self._worker(provider=provider) as (worker, service):
            self._enqueue(worker, service)
            self._process(worker, provider)
            self._assert_no_provider_activity(provider)

    def test_environment_change_after_authorization_cannot_redirect_construction(self):
        with self._worker(provider=None) as (worker, _):
            row = dict(self.proof.as_row())
            allowed, reasons, descriptor = worker._authorize_provider(
                [row], [self.payload])
            self.assertTrue(allowed, reasons)
            constructor = self.blockers["constructor"]
            constructor.stop()  # this case intentionally builds from the bound descriptor
            self.addCleanup(constructor.start)
            with patch.dict(os.environ, {
                    "AEGIS_LLM_PROVIDER": "opencode", "AEGIS_LLM_MODEL": "not-allowed",
                    "GEMINI_API_KEY": "changed-synthetic-key"}, clear=False):
                provider = worker._provider(descriptor)
            self.assertIs(type(provider), ai_provider.GeminiProvider)
            self.assertEqual(provider.model, ai_provider.GEMINI_MODEL)
            factory = self.blockers["descriptor_factory"].new
            factory.assert_called_once()
            self.assertIs(factory.call_args.args[0], descriptor)
            for key in ("factory", "from_env", "https", "http", "urlopen", "socket"):
                self.assertEqual(self.blockers[key].new.call_count, 0, key)

    def test_forged_public_identity_is_rejected_without_invocation(self):
        class ForgedProvider:
            provider, model = "gemini", ai_provider.GEMINI_MODEL

            def __init__(self):
                self.calls = 0

            def complete(self, system, user, *, timeout_s=None):
                self.calls += 1
                raise AssertionError("forged provider must not be invoked")

        provider = ForgedProvider()
        with self._worker(provider=provider) as (worker, _):
            row = dict(self.proof.as_row())
            allowed, reasons, descriptor = worker._authorize_provider(
                [row], [self.payload])
            self.assertFalse(allowed)
            self.assertIn("PROVIDER_IDENTITY_MISMATCH", reasons)
            self.assertIsNone(descriptor)
            self._assert_no_provider_activity(provider)

    def test_fallback_and_wrapper_providers_are_rejected(self):
        class WrappedProvider:
            def __init__(self, inner):
                self.inner = inner
                self.provider, self.model = inner.provider, inner.model
                self.calls = 0

            def complete(self, system, user, *, timeout_s=None):
                self.calls += 1
                raise AssertionError("wrapper must not be invoked")

        fallbacks = (
            ai_provider.FallbackProvider(_trusted_provider(), ai_provider.OfflineProvider()),
            WrappedProvider(_trusted_provider()),
        )
        for provider in fallbacks:
            with self.subTest(provider=type(provider).__name__):
                provider.calls = 0
                with self._worker(provider=provider) as (worker, _):
                    row = dict(self.proof.as_row())
                    allowed, reasons, _ = worker._authorize_provider([row], [self.payload])
                    self.assertFalse(allowed)
                    self.assertIn("PROVIDER_IDENTITY_MISMATCH", reasons)
                    self._assert_no_provider_activity(provider)

    def test_constructed_lookalike_is_rejected_before_invocation(self):
        class Lookalike:
            provider, model = "gemini", ai_provider.GEMINI_MODEL

            def __init__(self):
                self.calls = 0

            def complete(self, system, user, *, timeout_s=None):
                self.calls += 1
                raise AssertionError("constructed lookalike must not be invoked")

        lookalike = Lookalike()
        with self._worker(provider=None) as (worker, _):
            row = dict(self.proof.as_row())
            allowed, reasons, descriptor = worker._authorize_provider(
                [row], [self.payload])
            self.assertTrue(allowed, reasons)
            factory = self.blockers["descriptor_factory"].new
            factory.reset_mock()
            factory.side_effect = lambda descriptor: lookalike
            try:
                provider = worker._provider(descriptor)
            finally:
                factory.side_effect = None
            self.assertIsInstance(provider, WorkerOfflineProvider)
            self.assertEqual(lookalike.calls, 0)
            for key in ("constructor", "https", "http", "urlopen", "socket"):
                self.assertEqual(self.blockers[key].new.call_count, 0, key)

    def test_related_event_limit_fails_closed_with_zero_provider_calls(self):
        provider = _trusted_provider()
        primary, related = _linked_payloads("evt-evidence-limit", related_count=2)
        _, verifier = _make_batch_root(self.base / "limit-root",
                                       [primary, *related])
        env = patch.dict(os.environ, {"AEGIS_V2_CORRELATION_MAX_EVENTS": "2"},
                         clear=False)
        env.start()
        self.addCleanup(env.stop)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            job = worker.queue.get(primary["event_id"])
            with self.assertRaisesRegex(ValueError, "RELATED_EVENT_LIMIT_EXCEEDED"):
                worker._verified_batch(job)
            self._process(worker, provider)
            self._assert_no_provider_activity(provider)

    def test_synthetic_primary_with_production_related_has_zero_provider_calls(self):
        provider = _trusted_provider()
        primary, (related,) = _linked_payloads("evt-evidence-production")
        _, verifier = _make_batch_root(self.base / "production-root", [primary])
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary])
            digest = canonical_digest(related)
            binding = VerifiedProvenance(PRODUCTION, event_digest=digest)
            service.delivery.accept(related["event_id"], related.get("incident_key"),
                                    digest, binding)
            worker.enqueue(related, provenance=binding)
            self._process(worker, provider)
            self._assert_no_provider_activity(provider)

    def test_synthetic_primary_with_unknown_related_has_zero_provider_calls(self):
        provider = _trusted_provider()
        primary, (related,) = _linked_payloads("evt-evidence-unknown")
        _, verifier = _make_batch_root(self.base / "unknown-root", [primary])
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary])
            digest = canonical_digest(related)
            binding = VerifiedProvenance(UNKNOWN, event_digest=digest)
            service.delivery.accept(related["event_id"], related.get("incident_key"),
                                    digest, binding)
            worker.enqueue(related, provenance=binding)
            self._process(worker, provider)
            self._assert_no_provider_activity(provider)

    def test_synthetic_primary_with_mixed_dataset_has_zero_provider_calls(self):
        provider = _trusted_provider()
        primary, (related,) = _linked_payloads("evt-evidence-mixed")
        _, verifier = _make_batch_root(self.base / "mixed-root", [primary, related])
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, related])
            conn = sqlite3.connect(str(worker.queue.path))
            try:
                conn.execute("UPDATE jobs SET dataset_id=? WHERE event_id=?",
                             ("other-dataset", related["event_id"]))
                conn.commit()
            finally:
                conn.close()
            self._process(worker, provider)
            self._assert_no_provider_activity(provider)

    def test_related_event_digest_mismatch_has_zero_provider_calls(self):
        provider = _trusted_provider()
        primary, (related,) = _linked_payloads("evt-evidence-digest")
        _, verifier = _make_batch_root(self.base / "digest-root", [primary, related])
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, related])
            tampered = dict(related, full_log="changed after verification")
            conn = sqlite3.connect(str(worker.queue.path))
            try:
                conn.execute("UPDATE jobs SET payload_json=? WHERE event_id=?",
                             (json.dumps(tampered, sort_keys=True,
                                         separators=(",", ":"), ensure_ascii=False),
                              related["event_id"]))
                conn.commit()
            finally:
                conn.close()
            self._process(worker, provider)
            self._assert_no_provider_activity(provider)

    def test_related_event_mutation_after_verification_has_zero_provider_calls(self):
        provider = _trusted_provider()
        primary, (related,) = _linked_payloads("evt-evidence-mutation")
        _, verifier = _make_batch_root(self.base / "mutation-root", [primary, related])
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, related])
            original = worker._verified_batch

            def mutate_after_verification(job, config=None):
                batch = original(job, config)
                batch._payloads[1]["full_log"] = "mutated after verification"
                return batch

            with patch.object(worker, "_verified_batch",
                              side_effect=mutate_after_verification):
                self._process(worker, provider)
            self._assert_no_provider_activity(provider)

    def test_missing_or_truncated_related_evidence_fails_closed(self):
        provider = _trusted_provider()
        for case in ("missing", "truncated"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                runtime = base / "runtime"
                runtime.mkdir()
                primary, (related,) = _linked_payloads("evt-evidence-incomplete")
                _, verifier = _make_batch_root(base / "trusted-root", [primary])
                service = V2SocService(runtime)
                worker = AIL1Worker(service, DataReader(runtime),
                                    provider=provider, live_allowed=True,
                                    provenance_verifier=verifier, poll_s=1000)
                try:
                    _enqueue_verified(worker, service, verifier, [primary])
                    if case == "truncated":
                        conn = sqlite3.connect(str(worker.queue.path))
                        try:
                            conn.execute(
                                "INSERT INTO jobs (event_id, payload_json,"
                                " payload_sha256, status, run_after, created_at,"
                                " updated_at, level, severity) VALUES (?,?,?,?,?,?,?,?,?)",
                                (related["event_id"], "{", "a" * 64, "pending", 0,
                                 "2026-11-30T12:00:00Z", "2026-11-30T12:00:00Z",
                                 12, "critical"))
                            conn.commit()
                        finally:
                            conn.close()
                    self._process(worker, provider)
                    self._assert_no_provider_activity(provider)
                finally:
                    worker.close()
                    service.delivery.close()

    def test_reordered_and_duplicated_related_hints_bind_deterministically(self):
        provider = _trusted_provider()
        prompts = []
        complete = provider.complete

        def capture(system, user, *, timeout_s=None):
            prompts.append(user)
            return complete(system, user, timeout_s=timeout_s)

        provider.complete = capture
        primary, related = _linked_payloads("evt-evidence-order", related_count=2)
        primary["correlation"]["related_event_ids"] = [
            related[1]["event_id"], related[0]["event_id"], related[1]["event_id"]]
        _, verifier = _make_batch_root(self.base / "order-root", [primary, *related])
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            job = worker.queue.get(primary["event_id"])
            first = worker._verified_batch(job)
            second = worker._verified_batch(job)
            expected_ids = tuple(sorted([primary["event_id"],
                                         *(item["event_id"] for item in related)]))
            self.assertEqual(first.event_ids, expected_ids)
            self.assertEqual(second.event_ids, expected_ids)
            self.assertEqual(first.digests, second.digests)
            self.assertEqual(len(set(first.event_ids)), 3)
            worker.process_once()
        self.assertEqual(provider.calls, 1)
        prompt = json.loads(prompts[0])
        refs = [row["ref"] for row in prompt["events"]]
        self.assertEqual(refs, list(expected_ids))

    def test_verified_batch_is_byte_bound_and_ignores_unverified_ingest(self):
        provider = _trusted_provider()
        prompts = []
        complete = provider.complete

        def capture(system, user, *, timeout_s=None):
            prompts.append(user)
            return complete(system, user, timeout_s=timeout_s)

        provider.complete = capture
        primary, (related,) = _linked_payloads("evt-evidence-bytes")
        _, verifier = _make_batch_root(self.base / "bytes-root", [primary, related])
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, related])
            unverified = _payload("evt-unverified-ingest")
            unverified["incident_key"] = primary["incident_key"]
            unverified["timestamp"] = "2026-11-30T12:00:10Z"
            unverified["correlation"] = {"related_event_ids": [primary["event_id"]]}
            (service.v2_root / "ingest.jsonl").write_text(
                json.dumps(unverified, separators=(",", ":")) + "\n", encoding="utf-8")
            job = worker.queue.get(primary["event_id"])
            batch = worker._verified_batch(job)
            worker.process_once()
        self.assertEqual(provider.calls, 1)
        for key in ("factory", "from_env", "descriptor_factory", "constructor",
                    "https", "http", "urlopen", "socket"):
            self.assertEqual(self.blockers[key].new.call_count, 0, key)
        prompt = json.loads(prompts[0])
        refs = [row["ref"] for row in prompt["events"]]
        self.assertEqual(refs, list(batch.event_ids))
        self.assertNotIn(unverified["event_id"], refs)
        expected_binding = {
            event_id: {
                "payload_sha256": hashlib.sha256(raw).hexdigest(),
                "canonical_bytes": len(raw),
            } for event_id, raw in zip(batch.event_ids, batch._raws)
        }
        for row in prompt["events"]:
            expected_binding[row["ref"]]["analysis_sha256"] = \
                ia.analysis_prompt_digest(row)
        self.assertEqual(
            prompt["evidence_preservation"]["verified_payload_binding"],
            expected_binding)


    def _linked_case(self, name, provider, *, related_count=1):
        primary, related = _linked_payloads(name, related_count=related_count)
        _, verifier = _make_batch_root(self.base / f"{name}-root",
                                       [primary, *related])
        return primary, related, verifier

    def _expected_binding(self, worker, primary):
        job = worker.queue.get(primary["event_id"])
        batch = worker._verified_batch(job)
        incident, evidence, _ = worker._analysis_input(
            dict(primary), job, rows=batch.verified_payloads())
        return worker._validate_derived(batch, incident, evidence)

    @staticmethod
    def _binding_events(binding):
        return [{"event_id": event_id, **values}
                for event_id, values in sorted(binding.items())]

    def test_mutation_inside_analysis_input_has_zero_provider_calls(self):
        provider = _trusted_provider()
        primary, related, verifier = self._linked_case("evt-mut-inside", provider)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            original = AIL1Worker._analysis_input

            def mutate(payload, job, **kwargs):
                incident, evidence, result = original(payload, job, **kwargs)
                incident["events"][0]["payload_sha256"] = "0" * 64
                return incident, evidence, result

            with patch.object(AIL1Worker, "_analysis_input", side_effect=mutate):
                worker.process_once()
            self._assert_no_provider_activity(provider)

    def test_mutation_after_analysis_input_has_zero_provider_calls(self):
        provider = _trusted_provider()
        primary, related, verifier = self._linked_case("evt-mut-after", provider)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            captured = {}
            original_input = AIL1Worker._analysis_input
            original_provider = worker._provider

            def capture(payload, job, **kwargs):
                result = original_input(payload, job, **kwargs)
                captured["incident"] = result[0]
                captured["evidence"] = result[1]
                return result

            def mutate_provider(descriptor=None):
                captured["incident"]["events"][0]["event_id"] = "evt-mut-after-input"
                return original_provider(descriptor) if descriptor is not None \
                    else original_provider()

            with patch.object(AIL1Worker, "_analysis_input", side_effect=capture), \
                    patch.object(worker, "_provider", side_effect=mutate_provider):
                worker.process_once()
            self._assert_no_provider_activity(provider)

    def test_mutation_during_context_construction_has_zero_provider_calls(self):
        provider = _trusted_provider()
        primary, related, verifier = self._linked_case("evt-mut-context", provider)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            original = ia.build_context

            def mutate(incident, evidence, **kwargs):
                context = original(incident, evidence, **kwargs)
                context["events"][0]["ref"] = "evt-mutated-context"
                return context

            with patch.object(ia, "build_context", side_effect=mutate):
                worker.process_once()
            self._assert_no_provider_activity(provider)

    def test_mutation_immediately_before_completion_has_zero_provider_calls(self):
        provider = _trusted_provider()
        primary, related, verifier = self._linked_case("evt-mut-prompt", provider)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            original = ia.user_prompt

            def tamper(context):
                prompt = json.loads(original(context))
                prompt["events"][0]["payload_sha256"] = "0" * 64
                return ia._dump(prompt)

            with patch.object(ia, "user_prompt", side_effect=tamper):
                worker.process_once()
            self._assert_no_provider_activity(provider)

    def test_event_substitution_with_stale_binding_has_zero_provider_calls(self):
        provider = _trusted_provider()
        primary, related, verifier = self._linked_case("evt-stale-binding", provider)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            original = ia.build_context

            def substitute(incident, evidence, **kwargs):
                context = original(incident, evidence, **kwargs)
                context["events"][0]["ref"] = "evt-substituted"
                return context

            with patch.object(ia, "build_context", side_effect=substitute):
                worker.process_once()
            self._assert_no_provider_activity(provider)

    def test_event_removal_and_duplication_have_zero_provider_calls(self):
        provider = _trusted_provider()
        for mode in ("remove", "duplicate"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                runtime = base / "runtime"
                runtime.mkdir()
                primary, (related,) = _linked_payloads("evt-mut-membership")
                _, verifier = _make_batch_root(base / "trusted-root",
                                               [primary, related])
                service = V2SocService(runtime)
                worker = AIL1Worker(service, DataReader(runtime), provider=provider,
                                    live_allowed=True, provenance_verifier=verifier,
                                    poll_s=1000)
                try:
                    _enqueue_verified(worker, service, verifier, [primary, related])
                    original = ia.build_context

                    def mutate(incident, evidence, **kwargs):
                        context = original(incident, evidence, **kwargs)
                        if mode == "remove":
                            context["events"] = context["events"][1:]
                        else:
                            context["events"].append(dict(context["events"][-1]))
                        return context

                    with patch.object(ia, "build_context", side_effect=mutate):
                        worker.process_once()
                    self._assert_no_provider_activity(provider)
                finally:
                    worker.close()
                    service.delivery.close()

    def test_stage_and_excerpt_mutation_fail_closed_in_real_gate(self):
        provider = _trusted_provider()
        for field, value in (("stage", "evt-changed-stage"),
                             ("raw_excerpt", '{"changed":"excerpt"}')):
            with self.subTest(field=field):
                name = f"evt-analysis-{field}"
                primary, related, verifier = self._linked_case(name, provider)
                with self._worker(provider=provider, verifier=verifier) as (worker, service):
                    _enqueue_verified(worker, service, verifier, [primary, *related])
                    original = ia.build_context

                    def mutate(incident, evidence, **kwargs):
                        context = original(incident, evidence, **kwargs)
                        context["events"][0][field] = value
                        return context

                    with patch.object(ia, "build_context", side_effect=mutate):
                        worker.process_once()
                    self._assert_no_provider_activity(provider)

    def test_changed_fixture_digest_fails_closed_in_real_gate(self):
        provider = _trusted_provider()
        primary, related = _linked_payloads("evt-fixture-change")
        root, verifier = _make_batch_root(
            self.base / "fixture-change-root", [primary, *related])
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            fixture = root / "fixtures" / f"{primary['event_id']}.json"
            fixture.write_bytes(_descriptor_bytes(
                dict(primary, full_log="changed after verification")))
            worker.process_once()
            self._assert_no_provider_activity(provider)

    def test_missing_or_stale_analysis_binding_fails_closed(self):
        provider = _trusted_provider()
        for mode in ("missing", "stale"):
            with self.subTest(mode=mode):
                name = f"evt-binding-{mode}"
                primary, related, verifier = self._linked_case(name, provider)
                with self._worker(provider=provider, verifier=verifier) as (worker, service):
                    _enqueue_verified(worker, service, verifier, [primary, *related])
                    original = AIL1Worker._validate_derived

                    def degrade(batch, incident, evidence):
                        binding = original(batch, incident, evidence)
                        for values in binding.values():
                            if mode == "missing":
                                values.pop("analysis_sha256", None)
                            else:
                                values["analysis_sha256"] = "0" * 64
                        return binding

                    with patch.object(AIL1Worker, "_validate_derived",
                                      side_effect=degrade):
                        worker.process_once()
                    self._assert_no_provider_activity(provider)

    def test_no_worker_wide_authorization_survives_a_job(self):
        provider = _trusted_provider()
        primary, related, verifier = self._linked_case("evt-no-authority", provider)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            worker.process_once()
            self.assertFalse(hasattr(worker, "_authorized_descriptor"))
            self.assertIsInstance(worker._provider(), WorkerOfflineProvider)

    def test_prompt_truncation_retains_mandatory_binding(self):
        provider = _trusted_provider()
        prompts = []
        complete = provider.complete

        def capture(system, user, *, timeout_s=None):
            prompts.append(user)
            return complete(system, user, timeout_s=timeout_s)

        provider.complete = capture
        primary, related, verifier = self._linked_case("evt-truncate-binding", provider)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            expected = self._expected_binding(worker, primary)
            original = ia.build_context

            def oversize(incident, evidence, **kwargs):
                context = original(incident, evidence, **kwargs)
                context["investigation_context"] = {"oversized": "x" * 60000}
                return context

            with patch.object(ia, "build_context", side_effect=oversize):
                worker.process_once()
        self.assertEqual(provider.calls, 1)
        self.assertEqual(len(prompts), 1)
        self.assertLessEqual(len(prompts[0].encode("utf-8")), ia.MAX_PROMPT_BYTES)
        prompt = json.loads(prompts[0])
        self.assertEqual(prompt[ia.PROMPT_BINDING_KEY], {
            "schema": ia.PROMPT_BINDING_SCHEMA,
            "events": self._binding_events(expected),
        })
        self.assertEqual([row["ref"] for row in prompt["events"]],
                         list(expected))
        self.assertIn("CONTEXT_TRUNCATED", prompt["gaps"])

    def test_binding_too_large_fails_closed_without_provider(self):
        provider = _trusted_provider()
        primary, related, verifier = self._linked_case("evt-binding-too-large", provider)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            with patch.object(ai_provider, "MAX_INPUT_BYTES", 64):
                worker.process_once()
            self._assert_no_provider_activity(provider)

    def test_final_provider_request_body_has_exact_verified_binding(self):
        provider = _trusted_provider(fake_transport=False)
        connection = _FakeHTTPSConnection()
        self.blockers["https"].new.side_effect = \
            lambda *args, **kwargs: connection
        validated = []
        real_complete = provider.complete

        def capture(system, user, *, timeout_s=None):
            validated.append(user)
            return real_complete(system, user, timeout_s=timeout_s)

        provider.complete = capture
        primary, related, verifier = self._linked_case("evt-final-body", provider)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            expected = self._expected_binding(worker, primary)
            unverified = _payload("evt-unverified-body")
            unverified["incident_key"] = primary["incident_key"]
            unverified["correlation"] = {"related_event_ids": [primary["event_id"]]}
            (service.v2_root / "ingest.jsonl").write_text(
                json.dumps(unverified, separators=(",", ":")) + "\n",
                encoding="utf-8")
            worker.process_once()
        self.assertEqual(len(connection.requests), 1)
        method, path, raw, _ = connection.requests[0]
        self.assertEqual((method, path), ("POST", ai_provider.GEMINI_PATH))
        body = json.loads(raw)
        raw_user = body["input"]
        # The final HTTP body carries the validated prompt verbatim: no
        # character/byte truncation, normalization or re-encoding.
        self.assertEqual(len(validated), 1)
        self.assertEqual(raw_user, validated[0])
        self.assertEqual(raw_user.encode("utf-8"), validated[0].encode("utf-8"))
        self.assertLessEqual(len(raw_user.encode("utf-8")), ai_provider.MAX_INPUT_BYTES)
        user = json.loads(raw_user)
        self.assertEqual(user[ia.PROMPT_BINDING_KEY], {
            "schema": ia.PROMPT_BINDING_SCHEMA,
            "events": self._binding_events(expected),
        })
        self.assertEqual([row["ref"] for row in user["events"]], list(expected))
        self.assertNotIn(unverified["event_id"], json.dumps(user))
        for key in ("factory", "from_env", "descriptor_factory", "constructor",
                    "http", "urlopen", "socket"):
            self.assertEqual(self.blockers[key].new.call_count, 0, key)

    def test_final_validation_failure_makes_no_http_request(self):
        provider = _trusted_provider(fake_transport=False)
        connection = _FakeHTTPSConnection()
        self.blockers["https"].new.side_effect = \
            lambda *args, **kwargs: connection
        calls = []
        real_complete = provider.complete

        def counted(system, user, *, timeout_s=None):
            calls.append(user)
            return real_complete(system, user, timeout_s=timeout_s)

        provider.complete = counted
        primary, related, verifier = self._linked_case("evt-no-http", provider)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, [primary, *related])
            original = ia.build_context

            def mutate(incident, evidence, **kwargs):
                context = original(incident, evidence, **kwargs)
                context["events"][0]["payload_sha256"] = "0" * 64
                return context

            with patch.object(ia, "build_context", side_effect=mutate):
                worker.process_once()
        self.assertEqual(calls, [])
        self.assertEqual(connection.requests, [])

    def test_process_once_serializes_jobs_with_dedicated_lock(self):
        provider = _trusted_provider()
        payloads = [_payload("evt-job-lock-1"), _payload("evt-job-lock-2")]
        _, verifier = _make_batch_root(self.base / "lock-root", payloads)
        with self._worker(provider=provider, verifier=verifier) as (worker, service):
            _enqueue_verified(worker, service, verifier, payloads)
            guard = threading.Lock()
            state = {"active": 0, "peak": 0}

            def process(job):
                with guard:
                    state["active"] += 1
                    state["peak"] = max(state["peak"], state["active"])
                time.sleep(0.05)
                with guard:
                    state["active"] -= 1
                return {"event_id": job["event_id"], "status": "completed"}

            with patch.object(worker, "_process_job", side_effect=process):
                threads = [threading.Thread(target=worker.process_once)
                           for _ in range(2)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
            self.assertEqual(state["peak"], 1)
            self._assert_no_provider_activity(provider)

    def test_explicit_descriptors_isolate_provider_configurations(self):
        key_a = "synthetic-key-a"
        key_b = "synthetic-key-b"
        env = {"AEGIS_LLM_PROVIDER": "gemini",
               "AEGIS_LLM_MODEL": ai_provider.GEMINI_MODEL,
               "GEMINI_API_KEY": key_a}
        with patch.dict(os.environ, env, clear=False):
            descriptor_a = ai_provider.resolve_provider_descriptor(live_allowed=True)
            provider_a = _trusted_provider(key=key_a)
        with patch.dict(os.environ, dict(env, **{"GEMINI_API_KEY": key_b}),
                        clear=False):
            descriptor_b = ai_provider.resolve_provider_descriptor(live_allowed=True)
            provider_b = _trusted_provider(key=key_b)
        with self._worker(provider=provider_a) as (worker, _):
            self.assertIs(worker._provider(descriptor_a), provider_a)
            self.assertIsInstance(worker._provider(descriptor_b),
                                  WorkerOfflineProvider)
            worker.provider = provider_b
            self.assertIsInstance(worker._provider(descriptor_a),
                                  WorkerOfflineProvider)
            self.assertIs(worker._provider(descriptor_b), provider_b)
            self.assertIsNot(descriptor_a, descriptor_b)
            self.assertEqual(provider_a.calls, 0)
            self.assertEqual(provider_b.calls, 0)


    def test_concurrent_descriptor_resolution_is_not_worker_scoped(self):
        key_a = "synthetic-key-a"
        key_b = "synthetic-key-b"
        env = {"AEGIS_LLM_PROVIDER": "gemini",
               "AEGIS_LLM_MODEL": ai_provider.GEMINI_MODEL,
               "GEMINI_API_KEY": key_a}
        with patch.dict(os.environ, env, clear=False):
            descriptor_a = ai_provider.resolve_provider_descriptor(live_allowed=True)
            provider_a = _trusted_provider(key=key_a)
        with patch.dict(os.environ, dict(env, **{"GEMINI_API_KEY": key_b}),
                        clear=False):
            descriptor_b = ai_provider.resolve_provider_descriptor(live_allowed=True)
        with self._worker(provider=provider_a) as (worker, _):
            results = {}

            def resolve(name, descriptor):
                results[name] = worker._provider(descriptor)

            threads = [threading.Thread(target=resolve, args=(name, descriptor))
                       for name, descriptor in (("a", descriptor_a),
                                                ("b", descriptor_b))]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertIs(results["a"], provider_a)
            self.assertIsInstance(results["b"], WorkerOfflineProvider)


if __name__ == "__main__":
    unittest.main()
