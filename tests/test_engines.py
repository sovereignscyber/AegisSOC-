#!/usr/bin/env python3
"""Unit + data tests for the AegisSOC engines (stdlib unittest, no fixtures on disk)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engines"))

import ai_contract  # noqa: E402
import netdetect  # noqa: E402

BASE = datetime(2026, 11, 17, 20, 0, 0, tzinfo=timezone.utc)


def stamp(seconds: int) -> str:
    return (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def zeek_conn(src, dst, port, at, seconds=60, out=1200, path="conn"):
    return {"_path": path, "ts": (BASE + timedelta(seconds=at)).timestamp(),
            "id.orig_h": src, "id.orig_p": 40000 + at,
            "id.resp_h": dst, "id.resp_p": port, "proto": "tcp",
            "duration": 0.5, "orig_bytes": out, "resp_bytes": 200,
            "service": "http" if port == 80 else None, "uid": f"C{at}"}


def suricata_alert(at, src="192.0.2.4", dst="192.0.2.50", port=80,
                   signature="ET SCAN Possible Nmap User-Agent Observed"):
    return {
        "timestamp": stamp(at), "flow_id": 1449641257418515 + at,
        "in_iface": "ens33", "event_type": "alert",
        "src_ip": src, "src_port": 50123, "dest_ip": dst, "dest_port": port,
        "proto": "TCP",
        "alert": {"action": "allowed", "gid": 1, "signature_id": 2013504,
                  "rev": 3, "signature": signature,
                  "category": "Attempted Information Leak",
                  "severity": 2},
        "flow": {"bytes_toserver": 512, "bytes_toclient": 128, "age": 0.2},
    }


def aegis_alert(at, rule_id, description, src="192.0.2.4", level=10,
                full_log=""):
    return {
        "schema": "aegis.alert.v3", "event_id": f"ev{at}", "timestamp": stamp(at),
        "rule": {"id": rule_id, "level": level, "description": description,
                 "groups": ["local", "sshd"]},
        "agent": {"name": "web-server-01", "id": "003"},
        "asset": {"role": "web-server", "criticality": 8,
                  "source": {"ip": src}, "target": {"ip": "192.0.2.50"}},
        "data": {}, "full_log": full_log,
    }


def dns_event(src, domain, at):
    return {"_path": "dns", "ts": (BASE + timedelta(seconds=at)).timestamp(),
            "id.orig_h": src, "id.orig_p": 5353, "id.resp_h": "192.0.2.200",
            "id.resp_p": 53, "proto": "udp", "query": domain,
            "qtype_name": "A", "rcode_name": "NOERROR", "uid": f"D{at}"}


class TestNormalize(unittest.TestCase):
    def test_suricata_fields(self):
        event = netdetect.normalize(suricata_alert(0))
        self.assertEqual(event["schema"], "aegis.net.v1")
        self.assertEqual((event["src_ip"], event["src_port"]), ("192.0.2.4", 50123))
        self.assertEqual((event["dst_ip"], event["dst_port"]), ("192.0.2.50", 80))
        self.assertEqual(event["proto"], "tcp")
        self.assertEqual(event["signature_id"], 2013504)
        self.assertEqual(event["bytes_out"], 512)
        self.assertEqual(event["ts"], stamp(0))

    def test_html_entities_removed(self):
        raw = suricata_alert(0, signature="ET POLICY X &lt;script&gt; &amp; Y")
        self.assertEqual(netdetect.normalize(raw)["signature"],
                         "ET POLICY X <script> & Y")

    def test_zeek_dns(self):
        event = netdetect.normalize(dns_event("192.0.2.100", "example.com", 30))
        self.assertEqual(event["origin"], "zeek")
        self.assertEqual(event["kind"], "dns")
        self.assertEqual(event["domain"], "example.com")
        self.assertEqual(event["src_ip"], "192.0.2.100")

    def test_alert_uses_embedded_suricata(self):
        embedded = json.dumps(suricata_alert(0))
        alert = aegis_alert(0, "100611", "Suricata alert", full_log=embedded)
        event = netdetect.normalize(alert)
        self.assertEqual(event["dst_port"], 80)
        self.assertEqual(event["dst_ip"], "192.0.2.50")
        self.assertEqual(event["signature_id"], 2013504)
        self.assertEqual(event["rule_id"], "100611")

    def test_auth_outcome(self):
        fail = aegis_alert(0, "100100", "Multiple authentication failures (6 in 120s)")
        ok = aegis_alert(0, "100104", "Remote authentication success for user x")
        self.assertEqual(netdetect.normalize(fail)["auth"], "failure")
        self.assertEqual(netdetect.normalize(ok)["auth"], "success")

    def test_unknown_record_ignored(self):
        self.assertIsNone(netdetect.normalize({"hello": "world"}))
        self.assertIsNone(netdetect.normalize("not a dict"))


class TestDetections(unittest.TestCase):
    def test_port_scan_fires(self):
        records = [suricata_alert(i, port=1000 + i) for i in range(20)]
        events = [netdetect.normalize(r) for r in records]
        detections = netdetect.detect_port_scan(events)
        self.assertEqual(len(detections), 1)
        det = detections[0]
        self.assertEqual(det["severity"], "Medium")
        self.assertFalse(det["confirmed"])
        self.assertEqual(det["mitre"][0]["id"], "T1046")
        self.assertIn("ports", det["dst"])
        self.assertEqual(len(det["evidence"]), 20)

    def test_port_scan_below_threshold(self):
        records = [suricata_alert(i, port=1000 + i) for i in range(10)]
        events = [netdetect.normalize(r) for r in records]
        self.assertEqual(netdetect.detect_port_scan(events), [])

    def test_port_scan_outside_window(self):
        records = [suricata_alert(i * 600, port=1000 + i) for i in range(20)]
        events = [netdetect.normalize(r) for r in records]
        self.assertEqual(netdetect.detect_port_scan(events), [])

    def test_auth_burst_fires(self):
        records = [aegis_alert(i * 20, "100100", "authentication failure") for i in range(12)]
        events = [netdetect.normalize(r) for r in records]
        detections = netdetect.detect_auth_burst(events)
        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]["count"], 12)
        self.assertEqual(detections[0]["mitre"][0]["id"], "T1110")

    def test_auth_burst_below_threshold(self):
        records = [aegis_alert(i * 20, "100100", "authentication failure") for i in range(9)]
        events = [netdetect.normalize(r) for r in records]
        self.assertEqual(netdetect.detect_auth_burst(events), [])

    def test_beaconing_fires(self):
        records = [zeek_conn("192.0.2.9", "203.0.113.5", 443, i * 60) for i in range(8)]
        events = [netdetect.normalize(r) for r in records]
        detections = netdetect.detect_beaconing(events)
        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]["mitre"][0]["observed"], False)
        self.assertLessEqual(detections[0]["confidence"], 0.5)

    def test_beaconing_irregular_not_flagged(self):
        gaps = [5, 300, 12, 480, 7, 250, 30]
        records, clock = [], 0
        for gap in [0] + gaps:
            clock += gap
            records.append(zeek_conn("192.0.2.9", "203.0.113.5", 443, clock))
        events = [netdetect.normalize(r) for r in records]
        self.assertEqual(netdetect.detect_beaconing(events), [])

    def test_dns_long_labels(self):
        domain = "a" * 25 + "bcdefghijklmnopqrstuvwxyz.example.com"
        records = [dns_event("192.0.2.9", domain, i * 30) for i in range(6)]
        events = [netdetect.normalize(r) for r in records]
        detections = netdetect.detect_dns_anomaly(events)
        self.assertEqual(len(detections), 1)
        self.assertEqual(detections[0]["mitre"][0]["id"], "T1071.004")

    def test_dns_normal_queries_ignored(self):
        records = [dns_event("192.0.2.9", "www.example.com", i * 30) for i in range(10)]
        events = [netdetect.normalize(r) for r in records]
        self.assertEqual(netdetect.detect_dns_anomaly(events), [])

    def test_exfil_external_only(self):
        mass = netdetect.normalize(zeek_conn("192.0.2.9", "203.0.113.5", 443, 0, out=20_000_000))
        inside = netdetect.normalize(zeek_conn("192.0.2.9", "192.0.2.50", 443, 0, out=20_000_000))
        self.assertEqual(len(netdetect.detect_exfil([mass])), 1)
        self.assertEqual(netdetect.detect_exfil([inside]), [])

    def test_lateral_movement(self):
        records = [zeek_conn("192.0.2.9", f"192.0.2.{h}", 445, i * 30)
                   for i, h in enumerate((10, 11, 12, 13, 14))]
        events = [netdetect.normalize(r) for r in records]
        self.assertEqual(len(netdetect.detect_lateral(events)), 1)
        self.assertEqual(netdetect.detect_lateral(events[:3]), [])

    def test_ioc_match(self):
        records = [suricata_alert(0, src="203.0.113.66")]
        events = [netdetect.normalize(r) for r in records]
        detections = netdetect.detect_ioc(events, {"malicious_ip": {"203.0.113.66"}})
        self.assertEqual(len(detections), 1)
        self.assertIn("malicious_ip", detections[0]["name"])

    def test_detection_ids_are_stable(self):
        records = [suricata_alert(i, port=1000 + i) for i in range(16)]
        events = [netdetect.normalize(r) for r in records]
        first = netdetect.detect_port_scan(events)[0]["detection_id"]
        second = netdetect.detect_port_scan(list(reversed(events)))[0]["detection_id"]
        self.assertEqual(first, second)


class TestAssetsAndRun(unittest.TestCase):
    def test_asset_inventory(self):
        records = [suricata_alert(0), suricata_alert(1, port=443)]
        report = netdetect.run(records, labels={"192.0.2.50": "apache-web-server-crit8"})
        assets = {a["ip"]: a for a in report["assets"]}
        self.assertEqual(assets["192.0.2.50"]["ports"], [80, 443])
        self.assertTrue(assets["192.0.2.50"]["protected"])
        self.assertEqual(assets["192.0.2.50"]["role"], "apache-web-server-crit8")
        self.assertTrue(assets["192.0.2.50"]["internal"])
        self.assertFalse(assets["203.0.113.66"]["internal"] if "203.0.113.66" in assets else False)

    def test_run_empty_input(self):
        report = netdetect.run([])
        self.assertEqual(report["events"], 0)
        self.assertEqual(report["detections"], [])


class TestContract(unittest.TestCase):
    def good(self) -> dict:
        return {
            "schema": "aegis.ai.v1",
            "analysis_id": "an-1",
            "incident_id": "inc-1",
            "event_id": "ev1",
            "verdict": "tp",
            "attack_category": "Brute Force",
            "attack_description": "Repeated SSH failures followed by a success.",
            "severity": "High",
            "confidence": 0.82,
            "false_positive_probability": 0.15,
            "mitre_tactics": [{"id": "TA0006", "evidence_ref": "ev:rule"}],
            "mitre_techniques": [{"id": "T1110", "name": "Brute Force",
                                  "evidence_ref": "ev:rule", "observed": True}],
            "evidence": [{"ref": "ev:rule", "kind": "rule",
                          "summary": "100100 fired 14 times in 120s"}],
            "affected_assets": ["192.0.2.50"],
            "source_indicators": [{"type": "ip", "value": "192.0.2.4"}],
            "destination_indicators": [{"type": "ip", "value": "192.0.2.50"}],
            "related_events": ["ev2"],
            "investigation_steps": ["Check for a successful login from the same source"],
            "recommended_response": ["Propose a temporary block for analyst approval"],
            "analyst_attention_required": True,
            "reasoning_summary": "Failure burst then success on the same account.",
            "model_information": {"provider": "opencode", "model": "deepseek-v4.1-flash-free",
                                  "prompt_version": "aegis.ai.v1/2026-11-17"},
            "analysis_timestamp": "2026-11-17T20:05:00Z",
        }

    def test_valid_object_passes(self):
        obj = ai_contract.validate(self.good(), known_event_ids={"ev1", "ev2"},
                                   known_refs={"ev:rule"})
        self.assertEqual(obj["schema"], "aegis.ai.v1")

    def test_missing_field_rejected(self):
        bad = self.good()
        del bad["evidence"]
        with self.assertRaises(ai_contract.ContractError) as ctx:
            ai_contract.validate(bad)
        self.assertTrue(any("evidence: missing" in e for e in ctx.exception.errors))

    def test_unknown_field_rejected(self):
        bad = self.good()
        bad["advice_free_text"] = "block it"
        with self.assertRaises(ai_contract.ContractError) as ctx:
            ai_contract.validate(bad)
        self.assertTrue(any("unknown field" in e for e in ctx.exception.errors))

    def test_category_closed(self):
        bad = self.good()
        bad["attack_category"] = "Probably Bad Thing"
        with self.assertRaises(ai_contract.ContractError) as ctx:
            ai_contract.validate(bad)
        self.assertTrue(any("attack_category" in e for e in ctx.exception.errors))

    def test_mitre_without_evidence_rejected(self):
        bad = self.good()
        bad["mitre_techniques"][0]["evidence_ref"] = "ev:missing"
        with self.assertRaises(ai_contract.ContractError) as ctx:
            ai_contract.validate(bad)
        self.assertTrue(any("evidence_ref" in e for e in ctx.exception.errors))

    def test_mitre_without_any_evidence_rejected(self):
        bad = self.good()
        bad["evidence"] = []
        with self.assertRaises(ai_contract.ContractError):
            ai_contract.validate(bad)

    def test_unknown_evidence_ref_rejected(self):
        with self.assertRaises(ai_contract.ContractError) as ctx:
            ai_contract.validate(self.good(), known_refs={"ev:other"})
        self.assertTrue(any("not present in the analysed input" in e
                            for e in ctx.exception.errors))

    def test_unknown_related_event_rejected(self):
        with self.assertRaises(ai_contract.ContractError) as ctx:
            ai_contract.validate(self.good(), known_event_ids={"ev1"})
        self.assertTrue(any("related_events" in e for e in ctx.exception.errors))

    def test_probability_bounds(self):
        bad = self.good()
        bad["confidence"] = 1.4
        with self.assertRaises(ai_contract.ContractError):
            ai_contract.validate(bad)
        bad = self.good()
        bad["false_positive_probability"] = "high"
        with self.assertRaises(ai_contract.ContractError):
            ai_contract.validate(bad)

    def test_timestamp_must_be_utc(self):
        bad = self.good()
        bad["analysis_timestamp"] = "2026-11-17T20:05:00+02:00"
        with self.assertRaises(ai_contract.ContractError):
            ai_contract.validate(bad)

    def test_duplicate_evidence_ref_rejected(self):
        bad = self.good()
        bad["evidence"].append(dict(bad["evidence"][0]))
        with self.assertRaises(ai_contract.ContractError) as ctx:
            ai_contract.validate(bad)
        self.assertTrue(any("duplicate" in e for e in ctx.exception.errors))

    def test_describe_is_json_serialisable(self):
        json.dumps(ai_contract.describe())


class TestRealFeed(unittest.TestCase):
    """Invariants that must hold for the live store; skipped when it is absent."""

    feed = ROOT / "triage-data" / "feed.jsonl"
    triage = ROOT / "triage-data" / "triage.jsonl"

    def rows(self, path):
        return [json.loads(line) for line in
                path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]

    def test_feed_has_no_duplicate_event_ids(self):
        """K31 producer tripwire: a replayed source alert must not duplicate output.

        The old version checked the stale dashboard fixture and reported an
        unexpected success. The invariant is now proven against the actual
        producer by feeding it the same alert twice in two fresh processes.
        """
        script = ROOT / "integrations" / "custom-aegis.py"
        alert = {
            "timestamp": "2026-11-22T00:00:00Z",
            "location": "EventChannel",
            "manager": {"name": "wazuh-manager"},
            "agent": {"id": "001", "name": "web01", "ip": "192.0.2.50"},
            "rule": {"id": "100650", "level": 12,
                     "mitre": {"id": ["T1046"]}},
            "data": {"srcip": "203.0.113.66", "dstip": "192.0.2.50"},
            "full_log": "firewall dropped inbound packet from 203.0.113.66",
        }
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "forward.jsonl"
            env = dict(os.environ)
            env.update({
                "AEGIS_ENV_FILE": str(Path(tmp) / "missing.env"),
                "AEGIS_STATE": str(Path(tmp) / "state"),
                "AEGIS_NDJSON": str(out),
                "AEGIS_FAILED": str(Path(tmp) / "failed.jsonl"),
                "AEGIS_INTEGRATION_LOG": str(Path(tmp) / "integration.log"),
                "AEGIS_ASSETS_FILE": str(Path(tmp) / "assets.json"),
                "AEGIS_RESPONSE_LOG": str(Path(tmp) / "response.jsonl"),
                "AEGIS_MIN_LEVEL": "7",
            })
            envelope = json.dumps({"alert": alert})
            for _ in range(2):
                proc = subprocess.run([sys.executable, str(script)],
                                      input=envelope, text=True,
                                      capture_output=True, env=env, timeout=60)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            rows = [json.loads(line) for line in
                    out.read_text(encoding="utf-8").splitlines() if line.strip()]
            ids = [str(row.get("event_id") or "") for row in rows]
            self.assertEqual(len(rows), 1, "a replay must not append a second row")
            self.assertEqual(len(ids), len(set(ids)))
            self.assertEqual(rows[0]["schema"], "aegis.alert.v3")
            self.assertEqual(len(ids[0]), 32)

    @unittest.skipUnless(feed.exists(), "live feed not present")
    def test_engine_reads_live_feed(self):
        records, stats = netdetect.read_ndjson([self.feed])
        report = netdetect.run(records)
        self.assertEqual(report["events"], len(records))
        self.assertEqual(stats["skipped"], 0)
        self.assertGreater(len(report["assets"]), 0)

    @unittest.skipUnless(triage.exists(), "live store not present")
    def test_every_triage_record_has_event_id(self):
        rows = self.rows(self.triage)
        self.assertGreater(len(rows), 0)
        self.assertTrue(all(str(r.get("event_id") or "") for r in rows))


if __name__ == "__main__":
    unittest.main(verbosity=2)
