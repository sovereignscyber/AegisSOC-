#!/usr/bin/env python3
"""P4.2: durable store, hash-chained audit log and read-only verification.

Exactly the 24 tests approved in plan 5.6 (17 original + 7 remediation).
Every test uses a temporary directory; the real ``triage-data`` store is never
created or opened.

The invariant behind the whole file: an accepted analysis is written once,
never silently overwritten, never destroyed, and the audit trail can prove it.
Where a test deliberately damages the log, it also asserts that nothing was
"repaired".
"""
from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engines"))

import incident_analysis as ia


class _FlakyConnection:
    """Delegate to a connection, overriding ``execute`` or ``commit``."""
    def __init__(self, conn, *, execute=None, commit=None):
        self._conn = conn
        self._execute = execute
        self._commit = commit

    def execute(self, sql, *args, **kwargs):
        if self._execute is not None:
            return self._execute(sql, *args, **kwargs)
        return self._conn.execute(sql, *args, **kwargs)

    def commit(self):
        if self._commit is not None:
            return self._commit()
        return self._conn.commit()

    def __getattr__(self, name):
        return getattr(self._conn, name)


def envelope(*, input_digest="a" * 64, note="", ts="2026-11-18T00:00:00.000Z",
             decision="review", model_verdict="review", confidence=0.5,
             safety=(), reasons=("OK",), response_sha256="d" * 64,
             text="hello", incident_id="inc-1", event_id="evt-1",
             provider="fake", model="fake-1", fallback=False,
             approval_required=True, executable=False):
    """A minimal valid stored envelope; ``analysis_id`` is derived as in production."""
    env = {
        "schema": ia.ANALYSIS_SCHEMA,
        "record_version": 1,
        "analysis_id": "ana-pending",
        "incident_id": incident_id,
        "event_id": event_id,
        "decision": decision,
        "model_verdict": model_verdict,
        "verdict_source": "deterministic_gate",
        "analysis": {"schema": ia.CONTRACT_SCHEMA, "confidence": confidence},
        "platform": {"severity": {"level": 10, "label": "high"},
                     "safety_flags": list(safety),
                     "approval_required": approval_required,
                     "executable": executable},
        "gate": {"result": "passed", "reasons": list(reasons), "checks": []},
        "provenance": {
            "provider": provider, "model": model,
            "prompt_version": ia.PROMPT_VERSION,
            "contract_version": ia.CONTRACT_SCHEMA,
            "analysis_timestamp": ts, "latency_ms": 0, "fallback": fallback,
            "attempt_note": note,
            "input_digest": input_digest,
            "incident_digest": "b" * 64,
            "evidence_digest": "c" * 64,
            "response_sha256": response_sha256,
            "response_text": text,
            "truncated": False,
        },
    }
    env["analysis_id"] = "ana-" + ia._idem_key(env)[:16]
    return env


def _append_worker(db_path, audit_path, tag, barrier, results):
    """Child process for test 13: build envelopes, wait, then race on append."""
    try:
        store = ia.AnalysisStore(db_path, audit_path=audit_path)
        envs = [envelope(input_digest=hashlib.sha256(f"{tag}:{i}".encode()).hexdigest(),
                         ts=f"2026-11-18T00:00:{tag:02d}.{i:03d}Z")
                for i in range(3)]
        barrier.wait(60)
        outcomes = [store.put(env)[0] for env in envs]
        store.close()
        results.put((tag, outcomes, ""))
    except Exception as exc:                      # reported, never swallowed
        results.put((tag, None, f"{type(exc).__name__}: {exc}"))


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.db = self.tmp / "ai-analysis.db"
        self.audit = self.tmp / "ai-analysis-audit.jsonl"

    def tearDown(self):
        self._tmp.cleanup()

    def store(self):
        return ia.AnalysisStore(self.db, audit_path=self.audit)

    def case(self, name):
        directory = self.tmp / name
        directory.mkdir()
        return directory / "ai-analysis.db", directory / "ai-analysis-audit.jsonl"

    @staticmethod
    def lines(path):
        return Path(path).read_bytes().split(b"\n")[:-1]

    @staticmethod
    def rows(path):
        conn = sqlite3.connect(path)
        try:
            return conn.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
        finally:
            conn.close()

    @staticmethod
    def next_line(env, seq, prev):
        line = ia.AnalysisStore._audit_line(env, ia.AnalysisStore._fields(env))
        line["seq"] = seq
        line["prev_sha256"] = prev
        return ia._encode_line(line).rstrip(b"\n")


class TestStore(Base):
    # 1 ------------------------------------------------------------------ #
    def test_01_round_trip(self):
        env = envelope()
        with self.store() as store:
            inserted, stored = store.put(env)
            self.assertTrue(inserted)
            self.assertEqual(stored, env)
            self.assertEqual(store.find(env["analysis_id"]), env)
            self.assertIsNone(store.find("ana-0000000000000000"))
        self.assertEqual(len(self.lines(self.audit)), 1)

    # 2 ------------------------------------------------------------------ #
    def test_02_idempotency(self):
        env = envelope()
        with self.store() as store:
            first, row = store.put(env)
            again, same_row = store.put(env)
            self.assertTrue(first)
            self.assertFalse(again)
            self.assertEqual(row, same_row)
            self.assertEqual(store.stats()["rows"], 1)
        self.assertEqual(len(self.lines(self.audit)), 1)

    # 3 ------------------------------------------------------------------ #
    def test_03_versioning(self):
        first = envelope(input_digest="a" * 64, ts="2026-11-18T00:00:01.000Z")
        second = envelope(input_digest="b" * 64, ts="2026-11-18T00:00:02.000Z")
        self.assertNotEqual(first["analysis_id"], second["analysis_id"])
        with self.store() as store:
            self.assertTrue(store.put(first)[0])
            self.assertTrue(store.put(second)[0])
            stored = store.by_incident("inc-1")
            self.assertEqual([item["provenance"]["input_digest"] for item in stored],
                             ["b" * 64, "a" * 64])
        self.assertEqual(self.rows(self.db), 2)
        self.assertEqual(len(self.lines(self.audit)), 2)

    # 4 ------------------------------------------------------------------ #
    def test_04_immutability(self):
        env = envelope()
        with self.store() as store:
            store.put(env)
        conn = sqlite3.connect(self.db)
        try:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE analyses SET decision = 'tp'")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM analyses")
            conn.rollback()
        finally:
            conn.close()
        self.assertEqual(self.rows(self.db), 1)

    # 5 ------------------------------------------------------------------ #
    def test_05_reopen(self):
        env = envelope()
        with self.store() as store:
            store.put(env)
        with self.store() as store:
            self.assertEqual(store.find(env["analysis_id"]), env)
            version = store.db.execute(
                "SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0]
            self.assertEqual(version, ia.SCHEMA_VERSION)

    # 6 ------------------------------------------------------------------ #
    def test_06_foreign_and_missing_databases(self):
        with self.subTest("foreign file refused, bytes untouched"):
            path = self.tmp / "foreign.db"
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE thing (x TEXT)")
            conn.commit()
            conn.close()
            before = path.read_bytes()
            with self.assertRaises(ia.StoreError) as ctx:
                ia.AnalysisStore(path, audit_path=self.tmp / "foreign.jsonl")
            self.assertEqual(ctx.exception.code, "SCHEMA_MISSING")
            self.assertEqual(path.read_bytes(), before)

        with self.subTest("missing store and audit are warnings only"):
            missing_db = self.tmp / "missing.db"
            missing_audit = self.tmp / "missing.jsonl"
            result = ia.verify(missing_db, audit_path=missing_audit)
            self.assertTrue(result["ok"])
            self.assertEqual(result["errors"], [])
            self.assertEqual(result["warnings"], ["STORE_MISSING", "AUDIT_MISSING"])
            self.assertFalse(missing_db.exists())
            self.assertFalse(missing_audit.exists())

        with self.subTest("zero-byte store is SCHEMA_MISSING"):
            empty = self.tmp / "empty.db"
            empty.write_bytes(b"")
            result = ia.verify(empty, audit_path=self.tmp / "empty.jsonl")
            self.assertFalse(result["ok"])
            self.assertEqual(result["errors"], ["SCHEMA_MISSING"])
            self.assertEqual(empty.read_bytes(), b"")

        with self.subTest("valid schema, no rows, no audit"):
            db = self.tmp / "valid.db"
            audit = self.tmp / "valid.jsonl"
            ia.AnalysisStore(db, audit_path=audit).close()
            result = ia.verify(db, audit_path=audit)
            self.assertTrue(result["ok"])
            self.assertEqual(result["errors"], [])
            self.assertEqual(result["warnings"], ["AUDIT_MISSING"])
            self.assertEqual((result["rows"], result["audit_lines"]), (0, 0))
            self.assertFalse(audit.exists())

    # 7 ------------------------------------------------------------------ #
    def test_07_bad_schema_version(self):
        with self.store() as store:
            store.put(envelope())
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE meta SET value = '2' WHERE key = 'schema_version'")
        conn.commit()
        conn.close()
        with self.assertRaises(ia.StoreError) as ctx:
            self.store()
        self.assertEqual(ctx.exception.code, "SCHEMA_VERSION")
        result = ia.verify(self.db, audit_path=self.audit)
        self.assertIn("SCHEMA_VERSION", result["errors"])
        conn = sqlite3.connect(self.db)
        try:                                     # no migration happened
            self.assertEqual(
                conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()[0],
                "2")
        finally:
            conn.close()

    # 8 ------------------------------------------------------------------ #
    def test_08_audit_chain(self):
        with self.store() as store:
            for index, char in enumerate("abcdef"):
                store.put(envelope(input_digest=char * 64,
                                   ts=f"2026-11-18T00:00:0{index}.000Z"))
        lines = self.lines(self.audit)
        self.assertEqual(len(lines), 6)
        objects = [json.loads(line) for line in lines]
        self.assertEqual([obj["seq"] for obj in objects], [1, 2, 3, 4, 5, 6])
        self.assertEqual(objects[0]["prev_sha256"], ia._ZERO_SHA)
        for previous, current in zip(lines, lines[1:]):
            self.assertEqual(json.loads(current)["prev_sha256"],
                             hashlib.sha256(previous).hexdigest())
        result = ia.verify(self.db, audit_path=self.audit)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["warnings"], [])
        self.assertEqual((result["rows"], result["audit_lines"]), (6, 6))

    # 9 ------------------------------------------------------------------ #
    def test_09_audit_tamper(self):
        with self.subTest("edited line"):
            db, audit = self.case("edited")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                for char in "abc":
                    store.put(envelope(input_digest=char * 64))
            lines = self.lines(audit)
            changed = json.loads(lines[1])
            changed["decision"] = "tp"
            lines[1] = json.dumps(changed, separators=(",", ":")).encode()
            audit.write_bytes(b"\n".join(lines) + b"\n")
            result = ia.verify(db, audit_path=audit)
            self.assertFalse(result["ok"])
            self.assertIn("AUDIT_CHAIN_BROKEN", result["errors"])
            self.assertIn("prev_mismatch", result["detail"]["AUDIT_CHAIN_BROKEN"])

        with self.subTest("removed line"):
            db, audit = self.case("removed")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                for char in "abc":
                    store.put(envelope(input_digest=char * 64))
            lines = self.lines(audit)
            audit.write_bytes(b"\n".join(lines[1:]) + b"\n")
            result = ia.verify(db, audit_path=audit)
            self.assertFalse(result["ok"])
            self.assertIn("AUDIT_CHAIN_BROKEN", result["errors"])
            self.assertIn("first_line_prev_not_zero",
                          result["detail"]["AUDIT_CHAIN_BROKEN"])

    # 10 ----------------------------------------------------------------- #
    def test_10_safety_column(self):
        env = envelope(safety=["HIGH_SEVERITY_FP"])
        with self.store() as store:
            store.put(env)
        conn = sqlite3.connect(self.db)
        try:
            flags, stored = conn.execute(
                "SELECT safety_flags, envelope_json FROM analyses").fetchone()
        finally:
            conn.close()
        self.assertEqual(json.loads(flags), ["HIGH_SEVERITY_FP"])
        self.assertEqual(json.loads(stored)["platform"]["safety_flags"],
                         ["HIGH_SEVERITY_FP"])

    # 11 ----------------------------------------------------------------- #
    def test_11_crash_recovery(self):
        env = envelope()
        store = self.store()
        store._insert = mock.Mock(side_effect=RuntimeError("simulated crash"))
        with self.assertRaises(RuntimeError):
            store.put(env)
        store.close()

        first_line = self.audit.read_bytes()
        result = ia.verify(self.db, audit_path=self.audit)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["warnings"], ["ORPHAN_AUDIT"])
        self.assertEqual((result["rows"], result["audit_lines"]), (0, 1))

        with self.store() as retry:
            inserted, _ = retry.put(env)
            self.assertTrue(inserted)
            self.assertEqual(retry.stats()["rows"], 1)
        lines = self.lines(self.audit)
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0] + b"\n", first_line)

        result = ia.verify(self.db, audit_path=self.audit)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["warnings"], ["RETRY_AUDIT"])
        self.assertEqual((result["rows"], result["audit_lines"]), (1, 2))

    # 12 ----------------------------------------------------------------- #
    def test_12_partial_tail_fails_closed(self):
        for mode in ("partial", "invalid", "broken"):
            with self.subTest(mode=mode):
                db, audit = self.case(mode)
                store = ia.AnalysisStore(db, audit_path=audit)
                store.put(envelope(input_digest="a" * 64))
                store.put(envelope(input_digest="b" * 64))
                store.close()
                rows_before = self.rows(db)

                if mode == "partial":
                    damaged = audit.read_bytes() + b'{"seq": 3, "prev_sha'
                    expected = "AUDIT_TAIL_PARTIAL"
                elif mode == "invalid":
                    damaged = audit.read_bytes() + b'{"seq": 3, "prev_sha256": "nothex"}\n'
                    expected = "AUDIT_TAIL_INVALID"
                else:
                    lines = self.lines(audit)
                    last = json.loads(lines[1])
                    last["prev_sha256"] = "1" * 64
                    lines[1] = json.dumps(last, separators=(",", ":")).encode()
                    damaged = b"\n".join(lines) + b"\n"
                    expected = "AUDIT_CHAIN_BROKEN"
                audit.write_bytes(damaged)

                result = ia.verify(db, audit_path=audit)
                self.assertFalse(result["ok"])
                self.assertIn(expected, result["errors"])

                with ia.AnalysisStore(db, audit_path=audit) as writer:
                    with self.assertRaises(ia.StoreError) as ctx:
                        writer.put(envelope(input_digest="c" * 64))
                self.assertEqual(ctx.exception.code, expected)
                self.assertEqual(audit.read_bytes(), damaged)
                self.assertEqual(self.rows(db), rows_before)

    # 13 ----------------------------------------------------------------- #
    def test_13_concurrent_append_serialized(self):
        ia.AnalysisStore(self.db, audit_path=self.audit).close()   # schema once
        context = multiprocessing.get_context("spawn")
        barrier = context.Barrier(4)
        results = context.Queue()
        workers = [context.Process(target=_append_worker,
                                   args=(str(self.db), str(self.audit), tag,
                                         barrier, results))
                   for tag in range(4)]
        for worker in workers:
            worker.start()
        try:
            outcomes = [results.get(timeout=180) for _ in workers]
            for worker in workers:
                worker.join(timeout=180)
                self.assertEqual(worker.exitcode, 0, f"worker {worker.pid} failed")
        finally:
            results.close()
        self.assertEqual([item[2] for item in outcomes if item[2]], [])
        self.assertEqual(sorted(item[0] for item in outcomes), [0, 1, 2, 3])
        self.assertTrue(all(all(item[1]) for item in outcomes))

        lines = self.lines(self.audit)
        self.assertEqual(len(lines), 12)
        self.assertEqual([json.loads(line)["seq"] for line in lines], list(range(1, 13)))
        for previous, current in zip(lines, lines[1:]):
            self.assertEqual(json.loads(current)["prev_sha256"],
                             hashlib.sha256(previous).hexdigest())
        result = ia.verify(self.db, audit_path=self.audit)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["warnings"], [])
        self.assertEqual((result["rows"], result["audit_lines"]), (12, 12))

    # 14 ----------------------------------------------------------------- #
    def test_14_lock_timeout_is_writer_only(self):
        lock_path = self.audit.with_name(self.audit.name + ".lock")
        held = ia._audit_lock(lock_path, timeout_s=5.0)
        held.__enter__()
        try:
            with mock.patch.object(ia, "AUDIT_LOCK_TIMEOUT_S", 0.2), \
                    mock.patch.object(ia, "AUDIT_LOCK_RETRY_S", 0.01):
                with self.store() as store:
                    started = time.monotonic()
                    with self.assertRaises(ia.StoreError) as ctx:
                        store.put(envelope())
                    elapsed = time.monotonic() - started
                    self.assertEqual(ctx.exception.code, "AUDIT_LOCK_TIMEOUT")
                    self.assertLess(elapsed, 3.0)
                    self.assertFalse(self.audit.exists())
                    self.assertEqual(store.stats()["rows"], 0)
        finally:
            held.__exit__()

        with self.store() as store:
            self.assertTrue(store.put(envelope())[0])
        self.assertTrue(self.audit.exists())
        self.assertEqual(self.rows(self.db), 1)

    # 15 ----------------------------------------------------------------- #
    def test_15_short_and_zero_write(self):
        real_write = os.write

        with self.subTest("short writes still land byte for byte"):
            db, audit = self.case("short")
            env = envelope()

            def throttled(fd, data):
                return real_write(fd, bytes(data)[:7])

            with ia.AnalysisStore(db, audit_path=audit) as store:
                with mock.patch.object(ia.os, "write", side_effect=throttled):
                    self.assertTrue(store.put(env)[0])
            lines = self.lines(audit)
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])["analysis_id"], env["analysis_id"])
            self.assertTrue(ia.verify(db, audit_path=audit)["ok"])

        with self.subTest("zero-byte return fails without hanging"):
            db, audit = self.case("zero")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                with mock.patch.object(ia.os, "write", return_value=0):
                    with self.assertRaises(ia.StoreError) as ctx:
                        store.put(envelope())
                self.assertEqual(ctx.exception.code, "AUDIT_WRITE_FAILED")
            self.assertEqual(audit.read_bytes(), b"")
            self.assertEqual(self.rows(db), 0)

        with self.subTest("mid-write error keeps the prefix, never truncates"):
            db, audit = self.case("broken")
            calls = {"n": 0}

            def broken(fd, data):
                calls["n"] += 1
                if calls["n"] == 1:
                    return real_write(fd, bytes(data)[:10])
                raise OSError(5, "simulated I/O error")

            with ia.AnalysisStore(db, audit_path=audit) as store:
                with mock.patch.object(ia.os, "write", side_effect=broken):
                    with self.assertRaises(ia.StoreError) as ctx:
                        store.put(envelope())
                self.assertEqual(ctx.exception.code, "AUDIT_WRITE_FAILED")
                self.assertEqual(len(audit.read_bytes()), 10)
                with self.assertRaises(ia.StoreError) as latched:
                    store.put(envelope(input_digest="b" * 64))
                self.assertEqual(latched.exception.code, "AUDIT_WRITE_FAILED")
            self.assertEqual(len(audit.read_bytes()), 10)
            self.assertEqual(self.rows(db), 0)
            self.assertIn("AUDIT_TAIL_PARTIAL",
                          ia.verify(db, audit_path=audit)["errors"])

    # 16 ----------------------------------------------------------------- #
    def test_16_never_reads_a_moving_file(self):
        with self.store() as store:
            store.put(envelope())
        lock = self.audit.with_name(self.audit.name + ".lock")
        if lock.exists():
            lock.unlink()                    # setup: verify must not create it again
        db_before = (self.db.read_bytes(), self.db.stat().st_mtime_ns)
        audit_before = (self.audit.read_bytes(), self.audit.stat().st_mtime_ns)
        before = {path.name for path in self.tmp.iterdir()}

        calls = {"n": 0}

        def wobble(target):
            real = os.stat(target)
            calls["n"] += 1
            size = real.st_size + (calls["n"] % 2)
            return os.stat_result((real.st_mode, real.st_ino, real.st_dev,
                                   real.st_nlink, real.st_uid, real.st_gid,
                                   size, real.st_atime, real.st_mtime,
                                   real.st_ctime))

        with mock.patch.object(ia, "_stat", side_effect=wobble):
            result = ia.verify(self.db, audit_path=self.audit)

        self.assertFalse(result["ok"])
        self.assertIn("AUDIT_UNSTABLE", result["errors"])
        self.assertEqual(result["snapshot"]["status"], "UNSTABLE")
        self.assertEqual(result["snapshot"]["attempts"], 3)
        self.assertEqual((self.db.read_bytes(), self.db.stat().st_mtime_ns), db_before)
        self.assertEqual((self.audit.read_bytes(), self.audit.stat().st_mtime_ns),
                         audit_before)
        self.assertFalse(lock.exists())
        created = {path.name for path in self.tmp.iterdir()} - before
        self.assertLessEqual(created, {self.db.name + "-wal", self.db.name + "-shm"})

    # 17 ----------------------------------------------------------------- #
    def test_17_partial_chain_becomes_complete(self):
        with self.subTest("prefix validated, then the writer finishes the line"):
            db, audit = self.case("complete")
            env = envelope(input_digest="a" * 64)
            with ia.AnalysisStore(db, audit_path=audit) as store:
                store.put(env)
            first = self.lines(audit)[0]
            other = envelope(input_digest="b" * 64)
            second = self.next_line(other, seq=2,
                                    prev=hashlib.sha256(first).hexdigest())
            torn = first + b"\n" + second[: len(second) // 2]
            audit.write_bytes(torn)

            result = ia.verify(db, audit_path=audit)
            self.assertFalse(result["ok"])
            self.assertEqual(result["errors"], ["AUDIT_TAIL_PARTIAL"])
            self.assertEqual((result["rows"], result["audit_lines"]), (1, 1))
            self.assertEqual(audit.read_bytes(), torn)

            finished = {"done": False}

            def finish(target):
                if not finished["done"]:
                    finished["done"] = True
                    audit.write_bytes(first + b"\n" + second + b"\n")
                return os.stat(target)

            with mock.patch.object(ia, "_stat", side_effect=finish):
                result = ia.verify(db, audit_path=audit)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["errors"], [])
            self.assertEqual(result["warnings"], ["ORPHAN_AUDIT"])
            self.assertEqual((result["rows"], result["audit_lines"]), (1, 2))
            lines = self.lines(audit)
            self.assertEqual(json.loads(lines[1])["prev_sha256"],
                             hashlib.sha256(lines[0]).hexdigest())

        with self.subTest("broken prefix line plus a torn tail"):
            db, audit = self.case("broken-prefix")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                store.put(envelope(input_digest="a" * 64))
            first = json.loads(self.lines(audit)[0])
            first["prev_sha256"] = "1" * 64
            broken = json.dumps(first, separators=(",", ":")).encode()
            audit.write_bytes(broken + b"\n" + b'{"seq": 2, "prev_sha')
            result = ia.verify(db, audit_path=audit)
            self.assertEqual(result["errors"],
                             ["AUDIT_CHAIN_BROKEN", "AUDIT_TAIL_PARTIAL"])

        with self.subTest("row without a line plus a torn tail"):
            db, audit = self.case("row-without-line")
            with ia.AnalysisStore(db, audit_path=audit.with_name("elsewhere.jsonl")) as seed:
                seed.put(envelope(input_digest="a" * 64))
            self.assertFalse(audit.exists())
            audit.write_bytes(b'{"seq": 1, "prev_sha')
            result = ia.verify(db, audit_path=audit)
            self.assertEqual(result["errors"], ["MISSING_AUDIT", "AUDIT_TAIL_PARTIAL"])
            self.assertEqual((result["rows"], result["audit_lines"]), (1, 0))

    # 18 ----------------------------------------------------------------- #
    def test_18_analysis_id_must_be_derived(self):
        env = envelope()
        env["analysis_id"] = "ana-0000000000000000"
        with self.store() as store:
            with self.assertRaises(ia.StoreError) as ctx:
                store.put(env)
            self.assertEqual(ctx.exception.code, "ENVELOPE_INVALID")
            self.assertEqual(store.stats()["rows"], 0)
        self.assertFalse(self.audit.exists())

        with self.store() as store:
            self.assertTrue(store.put(envelope())[0])
        self.assertTrue(ia.verify(self.db, audit_path=self.audit)["ok"])

    # 19 ----------------------------------------------------------------- #
    def test_19_digests_must_be_hex(self):
        for name in ("input_digest", "incident_digest", "evidence_digest",
                     "response_sha256"):
            with self.subTest(field=name):
                db, audit = self.case(name)
                env = envelope()
                env["provenance"][name] = "not-a-digest"
                with ia.AnalysisStore(db, audit_path=audit) as store:
                    with self.assertRaises(ia.StoreError) as ctx:
                        store.put(env)
                    self.assertEqual(ctx.exception.code, "ENVELOPE_INVALID")
                    self.assertEqual(store.stats()["rows"], 0)
                self.assertFalse(audit.exists())

        with self.subTest("missing response_sha256"):
            db, audit = self.case("missing-response")
            env = envelope()
            del env["provenance"]["response_sha256"]
            with ia.AnalysisStore(db, audit_path=audit) as store:
                with self.assertRaises(ia.StoreError) as ctx:
                    store.put(env)
                self.assertEqual(ctx.exception.code, "ENVELOPE_INVALID")
            self.assertFalse(audit.exists())

        with self.subTest("uppercase hex refused"):
            db, audit = self.case("uppercase")
            env = envelope()
            env["provenance"]["input_digest"] = "A" * 64
            with ia.AnalysisStore(db, audit_path=audit) as store:
                with self.assertRaises(ia.StoreError) as ctx:
                    store.put(env)
                self.assertEqual(ctx.exception.code, "ENVELOPE_INVALID")

    # 20 ----------------------------------------------------------------- #
    def test_20_sqlite_errors_are_store_errors(self):
        with self.subTest("constructor"):
            with mock.patch.object(ia.sqlite3, "connect",
                                   side_effect=sqlite3.OperationalError("open failed")):
                with self.assertRaises(ia.StoreError) as ctx:
                    self.store()
            self.assertEqual(ctx.exception.code, "STORE_UNAVAILABLE")
            self.assertFalse(self.db.exists())

        with self.subTest("BEGIN"):
            db, audit = self.case("begin")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                real = store.db.execute

                def begin_fails(sql, *args, **kwargs):
                    if isinstance(sql, str) and sql.lstrip().upper().startswith("BEGIN"):
                        raise sqlite3.OperationalError("database is locked")
                    return real(sql, *args, **kwargs)

                store.db = _FlakyConnection(store.db, execute=begin_fails)
                with self.assertRaises(ia.StoreError) as ctx:
                    store.put(envelope())
                self.assertEqual(ctx.exception.code, "STORE_WRITE_FAILED")
            self.assertEqual(len(self.lines(audit)), 1)   # durable, never discarded
            self.assertEqual(self.rows(db), 0)

        with self.subTest("INSERT"):
            db, audit = self.case("insert")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                real = store.db.execute

                def insert_fails(sql, *args, **kwargs):
                    if isinstance(sql, str) and "INSERT INTO analyses" in sql:
                        raise sqlite3.OperationalError("disk I/O error")
                    return real(sql, *args, **kwargs)

                store.db = _FlakyConnection(store.db, execute=insert_fails)
                with self.assertRaises(ia.StoreError) as ctx:
                    store.put(envelope())
                self.assertEqual(ctx.exception.code, "STORE_WRITE_FAILED")
            self.assertEqual(len(self.lines(audit)), 1)
            self.assertEqual(self.rows(db), 0)

        with self.subTest("COMMIT"):
            db, audit = self.case("commit")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                def commit_fails():
                    raise sqlite3.OperationalError("disk full")

                store.db = _FlakyConnection(store.db, commit=commit_fails)
                with self.assertRaises(ia.StoreError) as ctx:
                    store.put(envelope())
                self.assertEqual(ctx.exception.code, "STORE_WRITE_FAILED")
            self.assertEqual(len(self.lines(audit)), 1)
            self.assertEqual(self.rows(db), 0)

        with self.subTest("UNIQUE(idem_key) under another analysis_id"):
            db, audit = self.case("unique")
            env = envelope()
            fields = ia.AnalysisStore._fields(env)
            ia.AnalysisStore(db, audit_path=audit).close()
            conn = sqlite3.connect(db)
            try:
                values = [fields[name] for name in ia._COLUMNS]
                values[ia._COLUMNS.index("analysis_id")] = "ana-0000000000000000"
                conn.execute(
                    f"INSERT INTO analyses ({', '.join(ia._COLUMNS)})"
                    f" VALUES ({', '.join('?' * len(ia._COLUMNS))})", values)
                conn.commit()
            finally:
                conn.close()
            with ia.AnalysisStore(db, audit_path=audit) as store:
                with self.assertRaises(ia.StoreError) as ctx:
                    store.put(env)
                self.assertEqual(ctx.exception.code, "IDEM_COLLISION")
                with self.assertRaises(ia.StoreError) as direct:
                    store._insert(fields)
                self.assertEqual(direct.exception.code, "IDEM_COLLISION")
                self.assertEqual(store.stats()["rows"], 1)
            self.assertFalse(audit.exists())      # refused before the append
            self.assertEqual(self.rows(db), 1)

    # 21 ----------------------------------------------------------------- #
    def test_21_envelope_binding_and_platform_reassert(self):
        def tamper(db, mutate):
            conn = sqlite3.connect(db)
            try:
                conn.execute("DROP TRIGGER analyses_no_update")
                raw = conn.execute("SELECT envelope_json FROM analyses").fetchone()[0]
                env = json.loads(raw)
                mutate(env)
                conn.execute(
                    "UPDATE analyses SET envelope_json = ?",
                    (json.dumps(env, sort_keys=True, separators=(",", ":"),
                                ensure_ascii=False),))
                conn.execute(
                    "CREATE TRIGGER analyses_no_update BEFORE UPDATE ON analyses"
                    " BEGIN SELECT RAISE(ABORT, 'analyses is append-only'); END")
                conn.commit()
            finally:
                conn.close()

        def rewrite_severity(env):
            env["platform"]["severity"]["label"] = "tampered"

        def set_executable(env):
            env["platform"]["executable"] = True

        def clear_approval(env):
            env["platform"]["approval_required"] = False

        with self.subTest("envelope rewrite is detected"):
            db, audit = self.case("envelope")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                store.put(envelope())
            tamper(db, rewrite_severity)
            result = ia.verify(db, audit_path=audit)
            self.assertFalse(result["ok"])
            self.assertIn("AUDIT_DIGEST_MISMATCH", result["errors"])
            self.assertNotIn("SCHEMA_MISSING", result["errors"])

        with self.subTest("executable true is ROW_INVALID"):
            db, audit = self.case("executable")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                store.put(envelope())
            tamper(db, set_executable)
            result = ia.verify(db, audit_path=audit)
            self.assertFalse(result["ok"])
            self.assertIn("ROW_INVALID", result["errors"])

        with self.subTest("approval_required false is ROW_INVALID"):
            db, audit = self.case("approval")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                store.put(envelope())
            tamper(db, clear_approval)
            result = ia.verify(db, audit_path=audit)
            self.assertFalse(result["ok"])
            self.assertIn("ROW_INVALID", result["errors"])

    # 22 ----------------------------------------------------------------- #
    def test_22_append_only_triggers_required(self):
        with self.store() as store:
            store.put(envelope())
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("DROP TRIGGER analyses_no_delete")
            conn.commit()
        finally:
            conn.close()
        before = self.db.read_bytes()
        result = ia.verify(self.db, audit_path=self.audit)
        self.assertFalse(result["ok"])
        self.assertIn("SCHEMA_MISSING", result["errors"])
        self.assertIn("analyses_no_delete", result["detail"]["SCHEMA_MISSING"])
        self.assertEqual(self.db.read_bytes(), before)

    # 23 ----------------------------------------------------------------- #
    def test_23_enoent_after_stat_is_unstable(self):
        with self.store() as store:
            store.put(envelope())
        before = self.audit.read_bytes()
        real_open = open

        def gone(path, *args, **kwargs):
            if str(path) == str(self.audit):
                raise FileNotFoundError(2, "No such file or directory", str(path))
            return real_open(path, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=gone):
            result = ia.verify(self.db, audit_path=self.audit)
        self.assertFalse(result["ok"])
        self.assertIn("AUDIT_UNSTABLE", result["errors"])
        self.assertNotIn("AUDIT_MISSING", result["errors"])
        self.assertEqual(result["snapshot"]["status"], "UNSTABLE")
        self.assertEqual(result["snapshot"]["attempts"], 3)
        self.assertTrue(self.audit.exists())
        self.assertEqual(self.audit.read_bytes(), before)

    # 24 ----------------------------------------------------------------- #
    def test_24_corrupt_confidence_is_row_invalid(self):
        with self.subTest("column"):
            db, audit = self.case("column")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                store.put(envelope())
            conn = sqlite3.connect(db)
            try:
                conn.execute("DROP TRIGGER analyses_no_update")
                conn.execute("PRAGMA ignore_check_constraints = ON")
                conn.execute("UPDATE analyses SET confidence = 'oops'")
                conn.execute(
                    "CREATE TRIGGER analyses_no_update BEFORE UPDATE ON analyses"
                    " BEGIN SELECT RAISE(ABORT, 'analyses is append-only'); END")
                conn.commit()
            finally:
                conn.close()
            result = ia.verify(db, audit_path=audit)
            self.assertFalse(result["ok"])
            self.assertIn("ROW_INVALID", result["errors"])

        with self.subTest("envelope"):
            db, audit = self.case("envelope")
            with ia.AnalysisStore(db, audit_path=audit) as store:
                store.put(envelope())
            conn = sqlite3.connect(db)
            try:
                conn.execute("DROP TRIGGER analyses_no_update")
                raw = conn.execute("SELECT envelope_json FROM analyses").fetchone()[0]
                env = json.loads(raw)
                env["analysis"]["confidence"] = "oops"
                conn.execute(
                    "UPDATE analyses SET envelope_json = ?",
                    (json.dumps(env, sort_keys=True, separators=(",", ":"),
                                ensure_ascii=False),))
                conn.execute(
                    "CREATE TRIGGER analyses_no_update BEFORE UPDATE ON analyses"
                    " BEGIN SELECT RAISE(ABORT, 'analyses is append-only'); END")
                conn.commit()
            finally:
                conn.close()
            result = ia.verify(db, audit_path=audit)
            self.assertFalse(result["ok"])
            self.assertIn("ROW_INVALID", result["errors"])


if __name__ == "__main__":
    unittest.main()
