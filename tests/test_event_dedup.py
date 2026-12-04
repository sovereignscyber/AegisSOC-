#!/usr/bin/env python3
"""K31: consumer-side event identity, conflict quarantine and durability.

Every test here is about one invariant: two different records must never share
one accepted identity, and no evidence may be destroyed while enforcing that.
"""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from event_dedup import (ACCEPTED, CONFLICT, DUPLICATE, MALFORMED,
                         EventDeduplicator, payload_sha256)

ROOT = Path(__file__).resolve().parent.parent
FEED = ROOT / "triage-data" / "feed.jsonl"


def record(event_id: str, **extra) -> dict:
    base = {"schema": "aegis.alert.v3", "event_id": event_id,
            "timestamp": "2026-11-18T00:00:00Z", "rule": {"id": "100100", "level": 10}}
    base.update(extra)
    return base


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.db = self.tmp / "identity.db"
        self.q = self.tmp / "quarantine.jsonl"
        self.out = self.tmp / "accepted.jsonl"
        self.dedup = EventDeduplicator(self.db, self.q, fsync=False)

    def tearDown(self):
        self.dedup.close()
        self._tmp.cleanup()

    def quarantine_lines(self) -> list[dict]:
        if not self.q.exists():
            return []
        return [json.loads(l) for l in self.q.read_text(encoding="utf-8").splitlines() if l]

    def reopen(self) -> EventDeduplicator:
        self.dedup.close()
        self.dedup = EventDeduplicator(self.db, self.q, fsync=False)
        return self.dedup


class IdentityTest(Base):
    def test_first_record_is_accepted_with_sequence(self):
        d = self.dedup.apply(record("e1"))
        self.assertEqual(d.kind, ACCEPTED)
        self.assertEqual(d.seq, 1)
        self.assertTrue(d)
        self.assertEqual(self.dedup.apply(record("e2")).seq, 2)

    def test_same_id_same_payload_is_a_duplicate(self):
        self.dedup.apply(record("e1"))
        d = self.dedup.apply(record("e1"))
        self.assertEqual(d.kind, DUPLICATE)
        self.assertEqual(len(self.quarantine_lines()), 0, "a duplicate is not a conflict")
        self.assertEqual(self.dedup.stats()["accepted"], 1)

    def test_key_order_and_spacing_are_not_identity(self):
        self.dedup.apply('{"event_id":"e1","a":1,"b":2}')
        d = self.dedup.apply('{ "b": 2, "a": 1, "event_id": "e1" }')
        self.assertEqual(d.kind, DUPLICATE)

    def test_same_id_different_payload_is_a_conflict(self):
        self.dedup.apply(record("e1", rule={"id": "100100", "level": 10}))
        second = record("e1", rule={"id": "100100", "level": 15})
        d = self.dedup.apply(second)
        self.assertEqual(d.kind, CONFLICT)
        self.assertNotEqual(d.payload_sha256, d.existing_sha256)
        self.assertEqual(d.reason, "same event_id, different payload")

    def test_conflict_preserves_both_records(self):
        first = record("e1", rule={"id": "100100", "level": 10})
        second = record("e1", rule={"id": "100100", "level": 15})
        self.dedup.apply(first)
        self.dedup.apply(second)
        lines = self.quarantine_lines()
        self.assertEqual(len(lines), 1)
        entry = lines[0]
        self.assertEqual(entry["kind"], CONFLICT)
        self.assertEqual(entry["event_id"], "e1")
        self.assertEqual(entry["existing_sha256"], payload_sha256(first))
        self.assertEqual(entry["payload_sha256"], payload_sha256(second))
        self.assertEqual(entry["record"], second, "the conflicting record is preserved verbatim")
        self.assertIn('"level":15', entry["raw"].replace(" ", ""))

    def test_conflict_does_not_overwrite_the_accepted_payload(self):
        first = record("e1", rule={"id": "100100", "level": 10})
        self.dedup.apply(first)
        self.dedup.apply(record("e1", rule={"id": "100100", "level": 15}))
        stored = self.dedup.db.execute(
            "SELECT payload_sha256 FROM accepted WHERE event_id='e1'").fetchone()[0]
        self.assertEqual(stored, payload_sha256(first))

    def test_third_distinct_payload_is_a_second_conflict(self):
        self.dedup.apply(record("e1", n=1))
        self.dedup.apply(record("e1", n=2))
        self.dedup.apply(record("e1", n=3))
        self.assertEqual(len(self.quarantine_lines()), 2)
        self.assertEqual(self.dedup.stats()["conflict"], 2)

    def test_repeated_identical_conflict_is_quarantined_once(self):
        self.dedup.apply(record("e1", n=1))
        self.dedup.apply(record("e1", n=2))
        self.dedup.apply(record("e1", n=2))
        self.assertEqual(len(self.quarantine_lines()), 1)

    def test_numeric_and_text_event_id_share_identity_but_not_payload(self):
        self.dedup.apply({"event_id": 7, "x": 1})
        self.assertEqual(self.dedup.apply({"event_id": 7, "x": 1}).kind, DUPLICATE)
        # Same identity once normalized, different payload bytes -> conflict, not silent merge.
        self.assertEqual(self.dedup.apply({"event_id": "7", "x": 1}).kind, CONFLICT)
        self.assertEqual(
            self.dedup.db.execute("SELECT event_id FROM accepted").fetchone()[0], "7")


class RestartTest(Base):
    def test_duplicate_and_conflict_decisions_survive_a_restart(self):
        self.dedup.apply(record("e1"))
        self.dedup.apply(record("e1", n=2))
        dedup = self.reopen()
        self.assertEqual(dedup.apply(record("e1")).kind, DUPLICATE)
        self.assertEqual(dedup.apply(record("e1", n=2)).kind, CONFLICT)
        self.assertEqual(dedup.apply(record("e2")).seq, 2, "sequence continues")
        self.assertEqual(len(self.quarantine_lines()), 1)

    def test_pending_export_is_recovered_on_open(self):
        self.dedup.apply(record("e1"))
        self.dedup.apply(record("e1", n=2))
        # Simulate a crash between the commit and the quarantine file write.
        self.q.unlink()
        self.dedup.db.execute("UPDATE quarantine SET exported = 0")
        self.dedup.db.commit()
        self.reopen()
        self.assertEqual(len(self.quarantine_lines()), 1)

    def test_replay_after_feed_rotation_is_still_a_duplicate(self):
        self.dedup.ingest_file(self._write("f1.jsonl", [record("e1"), record("e2")]))
        # Rotation: the producer starts a new file with the same history.
        rotated = self._write("f2.jsonl", [record("e1"), record("e3")])
        self.reopen()
        stats = self.dedup.ingest_file(rotated)
        self.assertEqual(stats["duplicate"], 1)
        self.assertEqual(stats["accepted"], 1)
        self.assertEqual(self.dedup.stats()["accepted"], 3)

    def _write(self, name: str, rows: list[dict]) -> Path:
        path = self.tmp / name
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        return path


class StreamTest(Base):
    def test_accepted_stream_preserves_order_and_bytes(self):
        rows = [record("e1"), record("e2"), record("e1"), record("e3"),
                record("e1", n=9)]
        stats = self.dedup.ingest_stream([json.dumps(r) for r in rows],
                                         accepted_path=self.out)
        self.assertEqual((stats["accepted"], stats["duplicate"], stats["conflict"]),
                         (3, 1, 1))
        written = [json.loads(l) for l in self.out.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([r["event_id"] for r in written], ["e1", "e2", "e3"],
                         "accepted output keeps input order")
        self.assertEqual((stats["first_seq"], stats["last_seq"]), (1, 3))

    def test_append_does_not_truncate_existing_output(self):
        self.dedup.ingest_stream([json.dumps(record("e1"))], accepted_path=self.out)
        self.dedup.ingest_stream([json.dumps(record("e2"))], accepted_path=self.out)
        self.assertEqual(len(self.out.read_text(encoding="utf-8").splitlines()), 2)

    def test_malformed_lines_do_not_stop_the_stream(self):
        lines = [
            '{"event_id":"e1"}',
            '{"event_id":"cut',                 # partially written
            '[1,2,3]',                          # not an object
            '{"no_id":true}',                   # no identity
            '',                                  # blank
            '{"event_id":"e2"}',
        ]
        stats = self.dedup.ingest_stream(lines, accepted_path=self.out)
        self.assertEqual(stats["accepted"], 2)
        self.assertEqual(stats["malformed"], 4, "cut line, array, missing id and blank")
        kinds = [q["reason"] for q in self.quarantine_lines()]
        self.assertTrue(any("invalid json" in k for k in kinds))
        self.assertIn("not a json object", kinds)
        self.assertIn("missing event_id", kinds)
        self.assertIn("empty record", kinds)
        self.assertEqual(len(self.out.read_text(encoding="utf-8").splitlines()), 2)

    def test_partial_tail_is_preserved_verbatim(self):
        self.dedup.apply('{"event_id":"cut')
        entry = self.quarantine_lines()[0]
        self.assertEqual(entry["kind"], MALFORMED)
        self.assertEqual(entry["raw"], '{"event_id":"cut')

    def test_true_line_numbers_are_recorded(self):
        path = self.tmp / "numbered.jsonl"
        path.write_text('{"event_id":"e1"}\n\n{"event_id":"cut\n', encoding="utf-8")
        self.dedup.ingest_file(path)
        self.assertEqual(self.quarantine_lines()[0]["line_no"], 3)

    def test_durable_accepted_output_with_fsync(self):
        durable = EventDeduplicator(self.tmp / "d.db", self.tmp / "d.jsonl", fsync=True)
        try:
            durable.ingest_stream([json.dumps(record("e1"))], accepted_path=self.out)
        finally:
            durable.close()
        self.assertEqual(len(self.out.read_text(encoding="utf-8").splitlines()), 1)
        fresh = sqlite3.connect(self.tmp / "d.db")
        try:
            self.assertEqual(fresh.execute("SELECT COUNT(*) FROM accepted").fetchone()[0], 1)
        finally:
            fresh.close()


class QuarantineIntegrityTest(Base):
    def test_verify_passes_on_genuine_quarantine(self):
        self.dedup.apply(record("e1"))
        self.dedup.apply(record("e1", n=2))
        self.assertEqual(self.dedup.verify(), {"ok": True, "checked": 1, "errors": []})

    def test_verify_detects_tampered_evidence(self):
        self.dedup.apply(record("e1"))
        self.dedup.apply(record("e1", n=2))
        row = self.dedup.db.execute(
            "SELECT id, record_json FROM quarantine").fetchone()
        tampered = json.loads(row[1])
        tampered["n"] = 999
        self.dedup.db.execute("UPDATE quarantine SET record_json=? WHERE id=?",
                              (json.dumps(tampered), row[0]))
        self.dedup.db.commit()
        report = self.dedup.verify()
        self.assertFalse(report["ok"])
        self.assertTrue(any("does not match" in e for e in report["errors"]))

    def test_stats_reconcile_with_quarantine_file(self):
        self.dedup.apply(record("e1"))
        self.dedup.apply(record("e1", n=2))
        self.dedup.apply("not json")
        stats = self.dedup.stats()
        self.assertEqual(stats["accepted"], 1)
        self.assertEqual(stats["conflict"], 1)
        self.assertEqual(stats["malformed"], 1)
        self.assertEqual(stats["quarantine_pending_export"], 0)
        self.assertEqual(len(self.quarantine_lines()), 2)


class LiveFeedTest(unittest.TestCase):
    """The real K31 defect: the producer repeats ids, the consumer must not pass them on."""

    @unittest.skipUnless(FEED.exists(), "live feed not present")
    def test_consumer_output_has_unique_ids_and_preserves_conflicts(self):
        rows = [json.loads(l) for l in
                FEED.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
        raw_ids = [str(r.get("event_id") or "") for r in rows]
        raw_has_dupes = len(raw_ids) != len(set(raw_ids))

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "accepted.jsonl"
            with EventDeduplicator(Path(tmp) / "identity.db", Path(tmp) / "q.jsonl",
                                   fsync=False) as dedup:
                stats = dedup.ingest_file(FEED, accepted_path=out)
                accepted = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]
                ids = [str(r.get("event_id") or "") for r in accepted]
                self.assertEqual(len(ids), len(set(ids)), "no id may appear twice downstream")
                self.assertEqual(stats["accepted"], len(accepted))
                surplus = len(raw_ids) - len(set(raw_ids))
                self.assertEqual(stats["conflict"] + stats["duplicate"], surplus,
                                 "every repeated id is either an exact duplicate or a conflict")
                if raw_has_dupes:
                    self.assertGreater(stats["conflict"], 0,
                                       "the producer defect must surface as a conflict")
                self.assertTrue(dedup.verify()["ok"])
                self.assertEqual(len(dedup.verify()["errors"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
