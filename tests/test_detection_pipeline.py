#!/usr/bin/env python3
"""Offline fixture tests: netdetect -> aegis.event.v1 -> detection.

Each fixture carries the raw input, the expected normalized fields, the
expected detection, severity, rule identifier and MITRE mapping. Where no
Python detector is implemented the fixture names the Wazuh rule that owns the
case; the rule's level and MITRE ids are read from rules/*.xml, not invented.
"""
from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engines"))

import event_schema  # noqa: E402
import netdetect  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures" / "detection"
EXPECTED_FIXTURES = {
    "ssh-brute-force", "port-scan", "dns-anomaly", "suspicious-outbound",
    "windows-auth-failures", "suspicious-powershell", "web-attack",
    "sql-injection", "path-traversal", "icmp-flood",
}

DETECTORS = {
    "port_scan": netdetect.detect_port_scan,
    "auth_burst": netdetect.detect_auth_burst,
    "beaconing": netdetect.detect_beaconing,
    "dns_tunnel": netdetect.detect_dns_anomaly,
    "exfil_volume": netdetect.detect_exfil,
    "lateral_movement": netdetect.detect_lateral,
}


def load_rules() -> dict:
    """Tolerant reader: some rule files hold more than one root element."""
    rules = {}
    rule_re = re.compile(r"<rule\b([^>]*)>(.*?)</rule>", re.S)
    for path in sorted((ROOT / "rules").glob("*.xml")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in rule_re.finditer(text):
            attrs = dict(re.findall(r'(\w+)="([^"]*)"', match.group(1)))
            rule_id = attrs.get("id")
            if not rule_id:
                continue
            mitre_block = re.search(r"<mitre>(.*?)</mitre>", match.group(2), re.S)
            mitre = re.findall(r"<id>([^<]+)</id>", mitre_block.group(1)) if mitre_block else []
            rules[rule_id] = {
                "level": int(attrs.get("level") or 0),
                "mitre": [item.strip() for item in mitre],
            }
    return rules


def load_fixtures() -> list:
    return [json.loads(path.read_text(encoding="utf-8"))
            for path in sorted(FIXTURES.glob("*.json"))]


class TestFixtureSet(unittest.TestCase):
    def test_exactly_the_expected_mission_classes_exist(self):
        self.assertEqual({item["fixture"] for item in load_fixtures()},
                         EXPECTED_FIXTURES)

    def test_every_fixture_has_a_rule_or_a_detector(self):
        for item in load_fixtures():
            expected = item["expected"]
            with self.subTest(fixture=item["fixture"]):
                self.assertTrue(expected.get("rule_id") or expected.get("detector"),
                                "mark NOT IMPLEMENTED instead of leaving this empty")

    def test_raw_inputs_are_present(self):
        for item in load_fixtures():
            with self.subTest(fixture=item["fixture"]):
                self.assertTrue(item["raw"])
                self.assertIn("file", item["raw_ref"])


class TestDetectionPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = load_rules()

    def setUp(self):
        self.normalizer = event_schema.Normalizer()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _normalize(self, item):
        events, mapped = [], []
        for index, raw in enumerate(item["raw"]):
            net = netdetect.normalize(raw)
            self.assertIsNotNone(net, f"{item['fixture']} raw[{index}] not recognized")
            event = self.normalizer.normalize(
                net, source_type=item["source_type"], raw_ref=item["raw_ref"],
                now=1_800_000_000 + index)
            self.assertIsNotNone(event)
            events.append(event)
            mapped.append(self.normalizer.to_detection_input(event))
        return events, mapped

    def _all_detections(self, events):
        found = []
        for key, detector in DETECTORS.items():
            for detection in detector(events):
                found.append((key, detection))
        for detection in netdetect.detect_ioc(events, {"test": set()}):
            found.append(("ioc", detection))
        return found

    def test_all_fixtures(self):
        for item in load_fixtures():
            expected = item["expected"]
            with self.subTest(fixture=item["fixture"]):
                events, mapped = self._normalize(item)
                event = events[0]

                self.assertEqual(event["schema"], "aegis.event.v1")
                self.assertEqual(event["event_type"], expected["event_type"])
                self.assertEqual(event["severity"]["level"], expected["severity_level"])
                self.assertEqual(event["severity"]["label"], expected["severity_label"])
                self.assertEqual(event.get("detection_rule_id"), expected["rule_id"])
                self.assertEqual(event.get("auth_outcome"), expected["auth_outcome"])
                self.assertEqual(event.get("mitre_technique") or [], expected["mitre"])
                self.assertEqual(mapped[0]["ref"], netdetect.normalize(item["raw"][0])["ref"])

                if expected["rule_id"]:
                    rule = self.rules.get(expected["rule_id"])
                    self.assertIsNotNone(
                        rule, f"rule {expected['rule_id']} does not exist")
                    self.assertEqual(rule["level"], expected["severity_level"],
                                     "fixture level drifted from the rule file")
                    self.assertEqual(sorted(rule["mitre"]), sorted(expected["mitre"]),
                                     "fixture MITRE drifted from the rule file")

                if expected["detector"]:
                    detections = DETECTORS[expected["detector"]](mapped)
                    self.assertGreaterEqual(len(detections), expected["min_detections"])
                    detection = detections[0]
                    self.assertEqual(detection["name"], expected["detection_name"])
                    self.assertEqual(detection["severity"], expected["detection_severity"])
                    self.assertFalse(detection["confirmed"])
                    self.assertTrue(detection["evidence"])
                    ids = [entry["id"] for entry in detection["mitre"]]
                    for technique in expected["detection_mitre"]:
                        self.assertIn(technique, ids)
                else:
                    # Wazuh owns this class; no Python detector may claim it.
                    self.assertEqual(self._all_detections(mapped), [],
                                     "an unimplemented detection must stay unimplemented")

    def test_duplicate_fixture_record_is_dropped(self):
        item = load_fixtures()[0]
        dedupe = event_schema.Dedupe(Path(self.tmp.name) / "dedupe.db")
        self.addCleanup(dedupe.close)
        normalizer = event_schema.Normalizer(dedupe)
        raw = item["raw"][0]
        net = netdetect.normalize(raw)
        first = normalizer.normalize(net, source_type=item["source_type"],
                                     raw_ref=item["raw_ref"], now=1_800_000_000)
        replay = normalizer.normalize(net, source_type=item["source_type"],
                                      raw_ref=item["raw_ref"], now=1_800_000_030)
        self.assertIsNotNone(first)
        self.assertIsNone(replay)
        self.assertEqual(normalizer.metrics.snapshot().get("duplicates"), 1)

    def test_unrecognized_input_is_not_invented(self):
        self.assertIsNone(netdetect.normalize({"unexpected": True}))
        shape = netdetect.normalize({"schema": "aegis.alert.v3", "rule": {"id": "100100"}})
        self.assertIsNone(shape["ts"])
        with self.assertRaises(event_schema.Quarantine):
            self.normalizer.normalize(shape, source_type="auth",
                                      raw_ref={"file": "fixture.log"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
