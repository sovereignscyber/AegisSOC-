#!/usr/bin/env python3
"""Phase 1 contract tests for ``aegis.event.v1`` (stdlib unittest, offline)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engines"))

import event_schema as es  # noqa: E402

RAW = {"file": "/var/ossec/logs/alerts/alerts.json", "inode": 12, "offset": 4096, "length": 320}

# the shape netdetect emits for a Zeek conn record
ZEEK = {
    "schema": "aegis.net.v1", "ref": "zeek:abc123", "ts": "2026-11-17T20:00:00Z",
    "origin": "zeek", "kind": "conn", "src_ip": "192.0.2.50", "src_port": 40000,
    "dst_ip": "192.0.2.100", "dst_port": 22, "proto": "tcp", "app": "ssh",
    "bytes_out": 1200, "bytes_in": 200, "duration": 0.5, "signature_id": None,
    "signature": None, "severity": None, "rule_id": None, "domain": None,
    "uri": None, "method": None, "auth": None,
}

SURICATA = dict(ZEEK, ref="suricata:def456", origin="suricata", kind="alert",
                signature_id=2001219, signature="ET SCAN Potential SSH Scan",
                severity=2, dst_port=22)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.norm = es.Normalizer(es.Dedupe(self.dir / "dedupe.db"))
        self.addCleanup(self.norm.dedupe.close)

    def norm_event(self, record=None, **kw):
        kw.setdefault("source_type", "network")
        kw.setdefault("raw_ref", RAW)
        kw.setdefault("source", {"product": "zeek", "agent_name": "siem"})
        return self.norm.normalize(record or dict(ZEEK), **kw)


class TestShape(Base):
    def test_required_fields_present(self):
        event = self.norm_event()
        for field in ("schema", "event_id", "timestamp", "ingested_at", "source",
                      "source_type", "event_type", "severity", "raw_log_reference",
                      "original_event"):
            self.assertIn(field, event)
        self.assertEqual(event["schema"], "aegis.event.v1")
        self.assertEqual(event["event_type"], "network")
        self.assertEqual(event["source"]["product"], "zeek")

    def test_source_identity_preserved(self):
        event = self.norm_event(source={"product": "wazuh", "instance": "mgr",
                                        "agent_id": "001", "agent_name": "web-01"})
        self.assertEqual(event["source"]["instance"], "mgr")
        self.assertEqual(event["source"]["agent_id"], "001")
        self.assertEqual(event["source"]["timestamp"], ZEEK["ts"])

    def test_timestamp_normalized_to_utc(self):
        cases = ["2026-11-17T22:00:00+02:00",
                 datetime(2026, 11, 17, 20, tzinfo=timezone.utc).timestamp()]
        for ts in cases:
            event = es.Normalizer().normalize(dict(ZEEK, ts=ts), source_type="network",
                                              raw_ref=RAW)
            self.assertEqual(event["timestamp"], "2026-11-17T20:00:00Z")

    def test_net_fields_and_zone(self):
        event = self.norm_event()
        self.assertEqual(event["src_ip"], "192.0.2.50")
        self.assertEqual(event["dst_port"], 22)
        self.assertEqual(event["network_zone"], "lan")
        self.assertEqual(event["asset_id"], "wazuh-manager-crit10")
        self.assertEqual(event["original_event"]["truncated"], False)

    def test_suricata_alert_keeps_rule_and_severity(self):
        event = self.norm_event(dict(SURICATA))
        self.assertEqual(event["event_type"], "alert")
        self.assertEqual(event["detection_rule_id"], 2001219)
        self.assertEqual(event["severity"], {"level": 2, "label": "unknown"})

    def test_unknown_fields_are_not_invented(self):
        event = self.norm_event()
        for absent in ("username", "process_name", "verdict", "ti", "correlation"):
            self.assertNotIn(absent, event)


class TestRejection(Base):
    def test_missing_timestamp_quarantined(self):
        rec = {k: v for k, v in ZEEK.items() if k != "ts"}
        with self.assertRaises(es.Quarantine) as ctx:
            self.norm_event(rec)
        self.assertIn("timestamp", ctx.exception.reason)
        self.assertEqual(self.norm.metrics.snapshot()["quarantined"], 1)

    def test_missing_raw_reference_quarantined(self):
        with self.assertRaises(es.Quarantine) as ctx:
            self.norm.normalize(dict(ZEEK), source_type="network", raw_ref={})
        self.assertIn("raw_log_reference", ctx.exception.reason)

    def test_unknown_source_type_quarantined(self):
        with self.assertRaises(es.Quarantine):
            self.norm_event(source_type="made-up")

    def test_unmappable_event_type_quarantined(self):
        rec = dict(ZEEK, kind="weird", origin="other")
        with self.assertRaises(es.Quarantine) as ctx:
            self.norm_event(rec)
        self.assertIn("event_type", ctx.exception.reason)

    def test_unknown_schema_quarantined(self):
        with self.assertRaises(es.Quarantine) as ctx:
            self.norm_event(dict(ZEEK, schema="aegis.something.v9"))
        self.assertIn("schema", ctx.exception.reason)

    def test_non_object_quarantined(self):
        with self.assertRaises(es.Quarantine):
            self.norm_event(record=["not", "an", "object"])

    def test_invalid_ip_and_port_dropped_event_kept(self):
        rec = dict(ZEEK, src_ip="999.1.1.1", dst_port=70000)
        event = self.norm_event(rec)
        self.assertNotIn("src_ip", event)
        self.assertNotIn("dst_port", event)
        self.assertEqual(sorted(event["field_invalid"]), ["dst_port", "src_ip"])
        self.assertEqual(event["event_type"], "network")

    def test_oversized_original_truncated_and_flagged(self):
        rec = dict(ZEEK, message="x" * 20000)
        event = self.norm_event(rec)
        self.assertTrue(event["original_event"]["truncated"])
        blob = json.dumps(event["original_event"]["data"])
        self.assertLessEqual(len(blob), es.MAX_ORIGINAL_BYTES)

    def test_missing_event_id_derived_from_source_reference(self):
        first = self.norm.normalize(dict(ZEEK), source_type="network", raw_ref=RAW)
        self.assertTrue(first["event_id"].startswith("evt-"))
        again = es.Normalizer().normalize(dict(ZEEK), source_type="network", raw_ref=RAW)
        self.assertEqual(first["event_id"], again["event_id"], "derivation must be stable")


class TestDedupe(Base):
    def test_same_window_duplicate_dropped_and_counted(self):
        self.assertIsNotNone(self.norm_event())
        self.assertIsNone(self.norm_event())
        self.assertEqual(self.norm.metrics.snapshot()["duplicates"], 1)

    def test_next_minute_is_a_new_event(self):
        self.assertIsNotNone(self.norm_event())
        self.assertIsNotNone(self.norm_event(dict(ZEEK, ts="2026-11-17T20:01:00Z")))

    def test_dedupe_survives_process_restart(self):
        self.assertIsNotNone(self.norm_event())
        self.norm.dedupe.close()
        reopened = es.Normalizer(es.Dedupe(self.dir / "dedupe.db"))
        self.addCleanup(reopened.dedupe.close)
        self.assertIsNone(reopened.normalize(dict(ZEEK), source_type="network", raw_ref=RAW))

    def test_expired_key_is_pruned(self):
        self.assertIsNotNone(self.norm_event())
        later = datetime.now(timezone.utc).timestamp() + es.DEDUPE_TTL_S + 60
        self.assertGreater(self.norm.dedupe.prune(now=later), 0)


class TestQueue(unittest.TestCase):
    def test_fifo_order_preserved(self):
        queue = es.BoundedQueue(3)
        for i in range(3):
            self.assertTrue(queue.put(i))
        self.assertEqual([queue.get(), queue.get(), queue.get()], [0, 1, 2])
        self.assertIsNone(queue.get())

    def test_overflow_is_backpressure_not_silence(self):
        queue = es.BoundedQueue(2)
        self.assertTrue(queue.put("a"))
        self.assertTrue(queue.put("b"))
        self.assertTrue(queue.full)
        self.assertFalse(queue.put("c"))
        self.assertEqual(queue.dropped, 1)
        self.assertEqual(len(queue), 2, "overflow must not evict accepted events")

    def test_zero_capacity_rejected(self):
        with self.assertRaises(ValueError):
            es.BoundedQueue(0)


class TestConstants(unittest.TestCase):
    def test_enums_match_contract(self):
        self.assertEqual(es.SCHEMA, "aegis.event.v1")
        self.assertEqual(es.SOURCE_TYPES,
                         ("endpoint", "network", "application", "auth", "firewall", "ti", "ai"))
        self.assertEqual(es.EVENT_TYPES,
                         ("auth", "process", "file", "network", "dns", "http", "alert",
                          "integrity", "config"))
        self.assertEqual(es.DEDUPE_WINDOW_S, 60)
        self.assertEqual(es.DEDUPE_TTL_S, 86400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
