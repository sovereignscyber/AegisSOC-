#!/usr/bin/env python3
"""Cross-source correlation: the four attack chains, plus the invariants.

Each scenario is fed as normalized ``aegis.event.v1`` records with the real
rule ids the correlation chains name. The point is not that a chain "fires" --
it is that it fires only on ordered, distinct, linked evidence inside one
window, and that an incident keeps every contributing event.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engines"))

from correlation import (CHAINS, Chain, Correlator, CorrelationStore, Stage,
                         correlate)

BASE = datetime(2026, 11, 18, 0, 0, 0, tzinfo=timezone.utc)


def at(seconds: int) -> str:
    return (BASE + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ev(event_id: str, seconds: int, rule: str, *, host="web01", product="wazuh",
       level=10, mitre=(), **fields) -> dict:
    event = {
        "schema": "aegis.event.v1",
        "event_id": event_id,
        "timestamp": at(seconds),
        "detection_rule_id": str(rule),
        "source": {"product": product},
        "source_type": "auth",
        "event_type": "alert",
        "severity": {"level": level, "label": "high"},
        "payload_sha256": "sha256-" + event_id,
        "mitre_technique": list(mitre),
    }
    if host is not None:
        event["hostname"] = host
    event.update(fields)
    return event


def ssh_events(host="web01", attacker="203.0.113.77", prefix="ssh",
               success_level=14) -> list[dict]:
    """Scenario 1: failures -> success -> sudo -> suspicious command."""
    ids = lambda name: f"{prefix}-{host}-{name}"
    common = {"host": host, "src_ip": attacker, "username": "root"}
    return [
        ev(ids("f1"), 0, "100100", auth_outcome="failure", mitre=["T1110"], **common),
        ev(ids("f2"), 10, "100100", auth_outcome="failure", mitre=["T1110"], **common),
        ev(ids("f3"), 20, "100100", auth_outcome="failure", mitre=["T1110"], **common),
        ev(ids("ok"), 30, "100102", auth_outcome="success", level=success_level,
           mitre=["T1078"], **common),
        ev(ids("sudo"), 60, "100302", process_name="sudo", mitre=["T1548"], **common),
        ev(ids("cmd"), 120, "100315", process_name="curl", mitre=["T1059"], **common),
    ]


def scan_events() -> list[dict]:
    """Scenario 2: scan -> suspicious connection -> malicious outbound."""
    return [
        ev("scan-1", 0, "101003", product="suricata", signature="ET SCAN",
           src_ip="203.0.113.50", mitre=["T1046"], level=9),
        ev("scan-2", 30, "100603", product="wazuh", duration=600.0,
           dst_ip="198.51.100.20", mitre=["T1071"], level=10),
        ev("scan-3", 60, "100601", product="zeek", bytes_out=900000,
           dst_ip="198.51.100.20", mitre=["T1041"], level=12),
    ]


def web_events() -> list[dict]:
    """Scenario 3: enumeration -> SQLi -> process -> outbound connection."""
    return [
        ev("web-1", 0, "100411", product="apache", uri="/admin/", method="GET",
           src_ip="203.0.113.9", mitre=["T1595"], level=8),
        ev("web-2", 20, "100400", product="apache", uri="/login", method="POST",
           src_ip="203.0.113.9", mitre=["T1190"], level=12),
        ev("web-3", 40, "101212", product="wazuh", event_type="process",
           process_name="sh", mitre=["T1059"], level=10),
        ev("web-4", 90, "100601", product="zeek", bytes_out=2000000,
           dst_ip="198.51.100.44", mitre=["T1041"], level=11),
    ]


def powershell_events() -> list[dict]:
    """Scenario 4: PowerShell -> persistence -> suspicious network connection."""
    return [
        ev("ps-1", 0, "100702", event_type="process", process_name="powershell.exe",
           mitre=["T1059.001"], level=12),
        ev("ps-2", 60, "101219", event_type="config", mitre=["T1547"], level=12),
        ev("ps-3", 120, "101227", product="suricata", domain="evil.example",
           dst_ip="198.51.100.66", mitre=["T1071.001"], level=12),
    ]


def replay(events, correlator=None) -> tuple[Correlator, list[dict]]:
    correlator = correlator or Correlator()
    emitted = []
    for event in events:
        emitted.extend(correlator.add(event))
    return correlator, emitted


class ScenarioTest(unittest.TestCase):
    def one(self, events) -> dict:
        correlator, emitted = replay(events)
        self.assertEqual(len(emitted), 1, correlator.metrics)
        incident = emitted[0]
        entry = correlator.store.get(incident["incident_id"])
        self.assertIsNotNone(entry, "the emitted incident is persisted, not just returned")
        self.assertEqual(incident["schema"], "aegis.incident.v1")
        return entry

    def test_scenario_1_ssh_compromise(self):
        incident = self.one(ssh_events())
        self.assertEqual(incident["chain_id"], "ssh-compromise")
        self.assertEqual([e["stage"] for e in incident["events"]],
                         ["ssh_failures", "ssh_success", "sudo", "suspicious_command"])
        self.assertEqual(incident["contributing_event_ids"],
                         ["ssh-web01-f3", "ssh-web01-ok", "ssh-web01-sudo",
                          "ssh-web01-cmd"])
        self.assertEqual(incident["first_seen"], at(20))
        self.assertEqual(incident["last_seen"], at(120))
        self.assertEqual(incident["duration_s"], 100.0)
        self.assertEqual(incident["severity"]["level"], 15)
        self.assertTrue(incident["severity"]["label"])
        self.assertIn("T1110", incident["mitre"]["techniques"])
        self.assertIn("T1548", incident["mitre"]["techniques"])
        self.assertEqual([t["id"] for t in incident["mitre"]["tactics"]],
                         ["TA0006", "TA0001", "TA0004", "TA0002"])
        self.assertEqual(incident["subjects"]["hosts"], ["web01"])
        self.assertEqual(incident["subjects"]["accounts"], ["root"])
        self.assertIn("203.0.113.77", incident["subjects"]["indicators"])
        self.assertTrue(incident["evidence_preserved"])
        self.assertTrue(incident["incident_id"].startswith("inc-"))

    def test_scenario_2_scan_to_c2_across_three_sources(self):
        incident = self.one(scan_events())
        self.assertEqual(incident["chain_id"], "scan-to-c2")
        self.assertEqual([e["stage"] for e in incident["events"]],
                         ["scan", "suspicious_connection", "malicious_outbound"])
        self.assertEqual(incident["sources"], sorted({"suricata", "zeek", "wazuh"}))
        self.assertEqual(incident["subject"], "hostname=web01",
                         "the asset is the subject, not the attacker address")

    def test_scenario_3_web_to_outbound(self):
        incident = self.one(web_events())
        self.assertEqual(incident["chain_id"], "web-to-outbound")
        self.assertEqual([e["stage"] for e in incident["events"]],
                         ["web_enumeration", "web_injection", "process", "outbound"])
        self.assertEqual(incident["sources"], sorted({"apache", "wazuh", "zeek"}))

    def test_scenario_4_powershell_persistence_c2(self):
        incident = self.one(powershell_events())
        self.assertEqual(incident["chain_id"], "powershell-persistence-c2")
        self.assertEqual([e["stage"] for e in incident["events"]],
                         ["powershell", "persistence", "network"])
        self.assertEqual(incident["severity"]["level"], 15)

    def test_timeline_is_ordered_and_offsets_are_relative(self):
        incident = self.one(ssh_events())
        timeline = incident["timeline"]
        self.assertEqual([t["offset_s"] for t in timeline], [0.0, 10.0, 40.0, 100.0])
        self.assertEqual([t["event_id"] for t in timeline],
                         incident["contributing_event_ids"])
        self.assertTrue(all(t["what"] for t in timeline))

    def test_incident_store_keeps_full_evidence(self):
        incident = self.one(ssh_events())
        evidence = incident["evidence"]
        self.assertEqual(len(evidence), 4)
        self.assertEqual(evidence[0]["event_id"], "ssh-web01-f3")
        self.assertEqual(evidence[0]["payload_sha256"], "sha256-ssh-web01-f3")
        self.assertEqual(evidence[0], ssh_events()[2],
                         "the contributing event is stored exactly as it arrived")

    def test_severity_is_capped_at_15(self):
        incident = self.one(ssh_events(success_level=15))
        self.assertEqual(incident["severity"]["level"], 15)

    def test_incident_id_is_deterministic(self):
        first = self.one(ssh_events())
        second = replay(ssh_events())[1][0]
        self.assertEqual(first["incident_id"], second["incident_id"])


class NegativeTest(unittest.TestCase):
    """Nothing here may produce an incident: that is the whole safety property."""

    def test_unmatched_event_is_counted_not_forced(self):
        correlator, emitted = replay([ev("noise-1", 0, "999999", host="web01")])
        self.assertEqual(emitted, [])
        self.assertEqual(correlator.metrics["matched"], 0)
        self.assertEqual(correlator.metrics["events"], 1)
        self.assertEqual(correlator.store.stats()["incidents"], 0)

    def test_window_expiry_breaks_the_chain(self):
        events = ssh_events()
        events[4]["timestamp"] = at(1900)          # sudo, 31 min after the start
        correlator, emitted = replay(events)
        self.assertEqual(emitted, [])
        self.assertGreaterEqual(correlator.metrics["expired"], 1)
        self.assertEqual(correlator.store.stats()["incidents"], 0)

    def test_out_of_order_stages_do_not_rewind_a_timeline(self):
        events = ssh_events()
        reordered = [events[3], events[0], events[1], events[2], events[4], events[5]]
        correlator, emitted = replay(reordered)
        self.assertEqual(emitted, [])
        self.assertEqual(correlator.store.stats()["incidents"], 0)

    def test_single_event_cannot_fill_two_stages(self):
        chain = Chain(chain_id="same-rule", title="t",
                      stages=(Stage("a", frozenset({"900001"})),
                              Stage("b", frozenset({"900001"}))),
                      window_s=600, subject_fields=("hostname",))
        correlator = Correlator(chains=[chain])
        first = ev("dup-a", 0, "900001")
        self.assertEqual(correlator.add(first), [])
        self.assertEqual(correlator.add(dict(first)), [],
                         "the same event_id cannot advance a second stage")
        self.assertEqual(correlator.metrics["incidents"], 0)
        emitted = correlator.add(ev("dup-b", 10, "900001"))
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0]["contributing_event_ids"], ["dup-a", "dup-b"])

    def test_different_subjects_do_not_share_a_incident(self):
        events = (ssh_events(host="web01", attacker="203.0.113.10", prefix="a")
                  + ssh_events(host="db01", attacker="203.0.113.11", prefix="b"))
        correlator, emitted = replay(events)
        self.assertEqual(len(emitted), 2)
        self.assertEqual({i["subject"] for i in emitted},
                         {"hostname=web01", "hostname=db01"})
        self.assertEqual(correlator.store.stats()["incidents"], 2)

    def test_partial_chain_emits_nothing(self):
        correlator, emitted = replay(ssh_events()[:4])
        self.assertEqual(emitted, [], "success alone is not an incident")
        self.assertEqual(correlator.store.stats()["incidents"], 0)

    def test_event_without_timestamp_is_ignored(self):
        correlator = Correlator()
        self.assertEqual(correlator.add({"event_id": "x", "detection_rule_id": "100100"}), [])
        self.assertEqual(correlator.metrics["events"], 0)

    def test_chain_needs_two_stages(self):
        with self.assertRaises(ValueError):
            Chain(chain_id="broken", title="t", stages=(Stage("only"),))


class SuppressionTest(unittest.TestCase):
    def test_replaying_the_same_chain_is_suppressed(self):
        correlator, first = replay(ssh_events())
        self.assertEqual(len(first), 1)
        store = correlator.store
        again, replayed = replay(ssh_events(), Correlator(store=store))
        self.assertEqual(len(replayed), 1)
        self.assertEqual(replayed[0]["status"], "duplicate")
        self.assertEqual(store.stats()["incidents"], 1, "no second row")
        self.assertGreaterEqual(again.metrics["suppressed"], 1)


class PersistenceTest(unittest.TestCase):
    def test_store_survives_a_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "correlation.db"
            with CorrelationStore(path) as store:
                correlator, emitted = replay(ssh_events(), Correlator(store=store))
                incident_id = emitted[0]["incident_id"]
                self.assertEqual(store.stats(), {"incidents": 1,
                                                 "by_chain": {"ssh-compromise": 1},
                                                 "event_links": 4})
            with CorrelationStore(path) as reopened:
                incident = reopened.get(incident_id)
                self.assertIsNotNone(incident)
                self.assertEqual(incident["contributing_event_ids"],
                                 ["ssh-web01-f3", "ssh-web01-ok", "ssh-web01-sudo",
                                  "ssh-web01-cmd"])
                self.assertEqual(len(incident["evidence"]), 4)
                self.assertEqual(len(reopened.list()), 1)
                # A replay after restart is still the same correlation.
                _, replayed = replay(ssh_events(), Correlator(store=reopened))
                self.assertEqual(replayed[0]["status"], "duplicate")
                self.assertEqual(reopened.stats()["incidents"], 1)


class ChainDefinitionTest(unittest.TestCase):
    def test_the_four_requested_chains_exist(self):
        self.assertEqual([c.chain_id for c in CHAINS],
                         ["ssh-compromise", "scan-to-c2", "web-to-outbound",
                          "powershell-persistence-c2"])
        for chain in CHAINS:
            self.assertGreaterEqual(len(chain.stages), 2)
            self.assertTrue(all(stage.rule_ids for stage in chain.stages),
                            f"{chain.chain_id}: every stage names real rule ids")

    def test_correlate_reports_store_and_metrics(self):
        report = correlate(scan_events())
        self.assertEqual(len(report["incidents"]), 1)
        self.assertEqual(report["store"]["incidents"], 1)
        self.assertEqual(report["metrics"]["incidents"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
