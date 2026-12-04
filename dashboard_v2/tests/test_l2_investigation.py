"""Local-only synthetic tests for the bounded V2 L2 investigation workflow."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engines"))
sys.path.insert(0, str(ROOT))

import soc_integration as si
from dashboard_v2 import ui
from dashboard_v2.app import RateLimiter, V2Handler, V2Server, load_users
from dashboard_v2.data import DataReader
from dashboard_v2.integrity import RuntimeIntegrity
from dashboard_v2.l2_investigation import (
    AUDIT_FILE, DECISIONS, INVESTIGATION_FILE, STATES, L2InvestigationService,
)
from dashboard_v2.service import V2SocService

ANALYST = {"username": "analyst", "role": "analyst"}
ADMIN = {"username": "admin", "role": "admin"}
VIEWER = {"username": "viewer", "role": "viewer"}
AI = {"username": "ai:bot", "role": "ai"}
USERS = {
    name: {**si.hash_password("pw"), "role": role}
    for name, role in (("admin", "admin"), ("analyst", "analyst"), ("viewer", "viewer"))
}


def _write(path: Path, rows) -> None:
    path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows),
                    encoding="utf-8")


def _incident(iid: str = "inc-l2-1") -> dict:
    refs = ["e-admin", "e-scan", "e-pentest", "e-software", "e-rule", "e-mal"]
    return {
        "incident_id": iid, "incident_key": "100001::host-a::198.51.100.5",
        "source_event_ids": refs, "evidence_refs": refs,
        "analysis_id": "an-l2-1", "verdict": "needs_investigation",
        "reports": [{"report_id": "rep-l1-1", "version": 1,
                     "source_analysis": "an-l2-1"}],
        "timeline": [{
            "event_id": "e-mal", "timestamp_utc": "2026-11-29T10:00:00Z",
            "timestamp_source": "observed", "offset_s": 0.0,
            "relationship": {"kind": "strong_evidence_relationship",
                             "confidence_rationale": "shared payload hash, not causal proof"},
            "provenance": {"payload_sha256": "a" * 64},
        }],
        "investigation_gaps": ["identity telemetry unavailable"],
        "incident_identity_status": "source_grouping_only_not_confirmed",
        "confirmed_relationships": [{"event_id": "e-legacy-alias"}],
    }


def _evidence() -> list[dict]:
    return [
        {"reference": "e-admin", "source": "ingest.jsonl", "rule_id": "100001",
         "description": "approved administrative maintenance change ticket", "verdict": ""},
        {"reference": "e-scan", "source": "feed.jsonl", "rule_id": "100002",
         "description": "nmap scan crawler recon", "verdict": ""},
        {"reference": "e-pentest", "source": "v2/ingest.jsonl", "rule_id": "100003",
         "description": "authorized penetration test red team", "verdict": ""},
        {"reference": "e-software", "source": "ingest.jsonl", "rule_id": "100004",
         "description": "software update package cron backup job", "verdict": ""},
        {"reference": "e-rule", "source": "triage.jsonl", "rule_id": "100005",
         "description": "false positive misconfigured rule tuning", "verdict": "fp"},
        {"reference": "e-mal", "source": "feed.jsonl", "rule_id": "100006",
         "description": "credential dump c2 beacon lateral movement exfiltration",
         "verdict": "tp"},
    ]


def _hashes(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)).replace("\\", "/"):
            hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob("*") if p.is_file()}


class L2ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.svc = L2InvestigationService(self.root)
        self.incident = _incident()
        self.evidence = _evidence()
        self.iid = self.incident["incident_id"]

    def tearDown(self):
        self.tmp.cleanup()

    def test_begin_builds_competing_hypotheses_and_preserves_semantics(self):
        before = copy.deepcopy(self.incident)
        snap = self.svc.begin(self.iid, ANALYST, self.incident, self.evidence)
        self.assertEqual(snap["state"], "l2_pending")
        self.assertEqual({h["hypothesis_id"] for h in snap["hypotheses"]},
                         {"H1", "H2", "H3", "H4", "H5", "H6"})
        self.assertEqual(snap["evidence_refs"], before["evidence_refs"])
        self.assertEqual(self.incident, before)  # never mutates the stored incident
        by_id = {h["hypothesis_id"]: h for h in snap["hypotheses"]}
        self.assertIn("e-admin", by_id["H1"]["supporting_evidence_ids"])
        self.assertIn("e-mal", by_id["H6"]["supporting_evidence_ids"])
        self.assertIn("e-scan", by_id["H2"]["supporting_evidence_ids"])
        self.assertIn("e-pentest", by_id["H3"]["supporting_evidence_ids"])
        self.assertIn("e-software", by_id["H4"]["supporting_evidence_ids"])
        self.assertIn("e-rule", by_id["H5"]["supporting_evidence_ids"])
        for hyp in snap["hypotheses"]:
            self.assertIn(hyp["status"], ("supported", "plausible", "weakened",
                                          "rejected", "unresolved"))
            self.assertTrue(hyp["missing_evidence"])
            self.assertFalse(hyp["causal_claim"])
            self.assertFalse(hyp["probability_claim"])
            self.assertNotIn("confidence", {k: v for k, v in hyp.items()
                                            if not isinstance(v, str)})
        self.assertIn("not revalidated", snap["semantics_note"])
        self.assertIn("source grouping key", snap["semantics_note"])
        self.assertEqual(snap["timeline"][0]["payload_sha256"], "a" * 64)
        self.assertEqual(snap["timeline"][0]["observed_offset_s"], 0.0)
        self.assertFalse(snap["timeline"][0]["causal_claim"])

    def test_decisions_are_local_and_state_transitions_are_deterministic(self):
        self.svc.begin(self.iid, ANALYST, self.incident, self.evidence)
        with self.assertRaises(si.SocError):
            self.svc.decision(self.iid, "close", ADMIN, "attempt to auto-close")
        with self.assertRaises(si.SocError):
            self.svc.decision(self.iid, "escalate", ADMIN, "too early")
        active = self.svc.decision(self.iid, "accept_ai", ANALYST,
                                   "accepted as advisory input only")
        self.assertEqual(active["state"], "l2_in_progress")
        done = self.svc.decision(self.iid, "false_positive", ANALYST,
                                 "authorization record disproves the alert")
        self.assertEqual(done["state"], "l2_completed")
        self.assertEqual(done["classification"], "False Positive")
        closed = self.svc.decision(self.iid, "close", ADMIN, "human closed the case")
        self.assertEqual(closed["state"], "closed")
        self.assertEqual([d["decision"] for d in closed["decisions"]],
                         ["accept_ai", "false_positive", "close"])
        report = self.svc.get(self.iid)["report"]
        for heading in ("## 1. Executive Summary", "## 2. Classification",
                        "## 3. Ranked hypotheses", "## 4. Evidence categories",
                        "## 5. P1.1 timeline (observed order)", "## 6. Scope",
                        "## 7. Completed actions (local investigation only)",
                        "## 8. Prioritized advisory next steps",
                        "## 9. Decision / disposition"):
            self.assertIn(heading, report)
        self.assertIn("No calibrated probability is asserted", report)
        self.assertIn("No external retrieval", report)
        self.assertEqual(set(STATES), {"new", "l1_completed", "l2_pending",
                                       "l2_in_progress", "awaiting_evidence",
                                       "l2_completed", "escalated", "closed"})
        self.assertEqual(set(DECISIONS), {"accept_ai", "reject_ai",
                                          "request_additional_investigation",
                                          "escalate", "false_positive",
                                          "confirmed_incident", "close"})

    def test_ai_and_invalid_human_identity_are_rejected(self):
        self.svc.begin(self.iid, ANALYST, self.incident, self.evidence)
        for actor in (AI, {}, {"username": "analyst"}, {"username": "x", "role": "viewer"}):
            with self.assertRaises(si.AuthorizationError):
                self.svc.decision(self.iid, "accept_ai", actor, "human rationale")
        with self.assertRaises(si.AuthorizationError):
            self.svc.decision(self.iid, "close", AI, "AI must never close")
        with self.assertRaises(si.AuthorizationError):
            self.svc.begin("inc-other", {"username": "x"}, self.incident, self.evidence)

    def test_evidence_request_lifecycle_duplicates_and_invalid_refs(self):
        self.svc.begin(self.iid, ANALYST, self.incident, self.evidence)
        self.svc.decision(self.iid, "accept_ai", ANALYST, "accepted as advisory input only")
        first = self.svc.request_evidence(
            self.iid, ANALYST, type="authorization_record",
            reason="need the signed change ticket", related_hypothesis="H1",
            expected_value="stored change ticket ref", priority="high")
        again = self.svc.request_evidence(
            self.iid, ANALYST, type="authorization_record",
            reason="need the signed change ticket", related_hypothesis="H1",
            expected_value="stored change ticket ref", priority="high")
        self.assertEqual(first["request_id"], again["request_id"])
        snap = self.svc.get(self.iid)
        self.assertEqual(snap["state"], "awaiting_evidence")
        self.assertEqual(len(snap["evidence_requests"]), 1)
        self.assertEqual(snap["evidence_requests"][0]["status"], "open")
        with self.assertRaises(si.SocError):
            self.svc.fulfill_evidence(self.iid, first["request_id"], ANALYST, "e-not-stored")
        done = self.svc.fulfill_evidence(self.iid, first["request_id"], ANALYST, "e-admin",
                                         "linked existing stored reference")
        self.assertEqual(done["status"], "fulfilled")
        self.assertTrue(done["resolved_at"])
        self.assertEqual(self.svc.get(self.iid)["state"], "l2_in_progress")
        self.assertEqual(self.svc.fulfill_evidence(
            self.iid, first["request_id"], ANALYST, "e-admin"), done)
        with self.assertRaises(si.SocError):
            self.svc.fulfill_evidence(self.iid, first["request_id"], ANALYST, "e-scan")
        with self.assertRaises(si.SocError):
            self.svc.request_evidence(self.iid, ANALYST, type="raw_alert", reason="x",
                                      related_hypothesis="H1", expected_value="x",
                                      priority="high")

    def test_audit_is_append_only_and_writes_only_v2_l2_files(self):
        self.svc.begin(self.iid, ANALYST, self.incident, self.evidence)
        self.svc.decision(self.iid, "accept_ai", ANALYST, "human accepted advisory output")
        snap = self.svc.get(self.iid)
        audit = snap["audit"]
        self.assertTrue(all(row["record_type"] == "l2_audit" for row in audit))
        self.assertEqual({row["actor_type"] for row in audit}, {"system", "human"})
        self.assertTrue(all(row["analysis_version"] == "an-l2-1@v1" for row in audit))
        self.assertTrue(all(row["evidence_refs"] for row in audit))
        decision_rows = [r for r in audit if r["action"] == "human_decision"]
        self.assertEqual(len(decision_rows), 1)
        self.assertEqual(decision_rows[0]["actor"], "analyst")
        self.assertEqual(decision_rows[0]["actor_role"], "analyst")
        self.assertEqual(decision_rows[0]["from_state"], "l2_pending")
        self.assertEqual(decision_rows[0]["to_state"], "l2_in_progress")
        self.assertTrue(decision_rows[0]["decision_id"])
        self.assertIn("accepted advisory", decision_rows[0]["rationale"])
        self.assertNotIn("password", json.dumps(audit).lower())
        self.assertNotIn("csrf", json.dumps(audit).lower())
        self.assertNotIn("tamper-proof", snap["report"].lower())
        self.assertEqual({p.name for p in self.root.iterdir() if p.is_file()},
                         {INVESTIGATION_FILE, AUDIT_FILE})
        snapshots = [json.loads(line) for line in
                     (self.root / INVESTIGATION_FILE).read_text(encoding="utf-8").splitlines()]
        self.assertTrue(all(r["record_type"] == "l2_snapshot" for r in snapshots))
        self.assertTrue(all(r["version"] == i + 1 for i, r in enumerate(snapshots)))

    def test_legacy_is_rejected_and_unknown_semantics_are_not_reinterpreted(self):
        legacy = dict(self.incident, legacy=True, read_only=True)
        with self.assertRaises(si.SocError):
            self.svc.begin(self.iid, ANALYST, legacy, self.evidence)
        unknown = copy.deepcopy(self.incident)
        unknown.pop("incident_identity_status")
        unknown["timeline"][0]["relationship"]["kind"] = "legacy_unknown_alias"
        unknown["timeline"][0].pop("timestamp_source")
        snap = self.svc.begin(self.iid, ANALYST, unknown, self.evidence)
        self.assertIn("not reinterpreted as validated", snap["semantics_note"])
        self.assertIn("legacy relationship aliases present", snap["semantics_note"])
        self.assertEqual(snap["timeline"][0]["relationship_kind"], "legacy_unknown_alias")
        self.assertEqual(snap["timeline"][0]["timestamp_source"], "unknown")

    def test_persistence_recovery_and_duplicate_begin(self):
        first = self.svc.begin(self.iid, ANALYST, self.incident, self.evidence)
        duplicate = self.svc.begin(self.iid, ADMIN, self.incident, self.evidence)
        self.assertEqual(first["investigation_id"], duplicate["investigation_id"])
        self.assertEqual(duplicate["version"], first["version"])
        self.svc.decision(self.iid, "reject_ai", ANALYST, "AI verdict was not accepted")
        recovered = L2InvestigationService(self.root).get(self.iid)
        self.assertEqual(recovered["state"], "l2_in_progress")
        self.assertEqual(recovered["version"], first["version"] + 1)
        self.assertEqual(len(recovered["decisions"]), 1)
        self.assertEqual(recovered["ai_assessment"]["human_disposition"], "reject_ai")
        self.assertTrue(recovered["status"], "active")

    def test_concurrent_duplicate_and_competing_decisions_are_bounded(self):
        self.svc.begin(self.iid, ANALYST, self.incident, self.evidence)
        results, errors = [], []

        def same():
            try:
                results.append(self.svc.decision(self.iid, "accept_ai", ANALYST,
                                                 "same rationale repeated"))
            except Exception as exc:  # collected for assertion
                errors.append(exc)

        threads = [threading.Thread(target=same) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertFalse(errors)
        self.assertEqual(len({r["decisions"][0]["decision_id"] for r in results}), 1)
        self.assertEqual(len(self.svc.get(self.iid)["decisions"]), 1)

        outcomes, conflicts = [], []

        def competing(decision):
            try:
                outcomes.append(self.svc.decision(self.iid, decision, ADMIN,
                                                  "competing human disposition"))
            except si.SocError as exc:
                conflicts.append(exc)

        threads = [threading.Thread(target=competing, args=(d,))
                   for d in ("false_positive", "confirmed_incident")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(self.svc.get(self.iid)["state"], "l2_completed")


class L2HttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        env = {"AEGIS_V2_USERS": json.dumps(USERS)}
        for key in ("AEGIS_SOC_USERS", "AEGIS_WAZUH_API_USER", "AEGIS_WAZUH_API_PASSWORD",
                    "AEGIS_LLM_CMD", "AEGIS_LLM_KEY", "AEGIS_VT_API_KEY", "VIRUSTOTAL_KEY"):
            env[key] = ""
        self.env = patch.dict(os.environ, env)
        self.env.start()
        _write(self.root / "ingest.jsonl", [{
            "event_id": "evt-l2-1", "timestamp": "2026-11-29T10:00:00Z",
            "rule": {"id": "100001", "description": "approved administrative maintenance"},
            "severity": {"level": 10}, "agent": {"name": "host-a"},
            "data": {"srcip": "198.51.100.5"}, "verdict": "needs_investigation",
        }])
        self.service = V2SocService(self.root)
        self.service.users = load_users()
        self.reader = DataReader(self.root)
        V2Handler.service = self.service
        V2Handler.reader = self.reader
        V2Handler.l2 = L2InvestigationService(self.service.v2_root)
        V2Handler.integrity = RuntimeIntegrity(root=self.root,
                                               manifest_path=self.root / "manifest.json")
        V2Handler.users = self.service.users
        V2Handler.limiter = RateLimiter()
        self.server = V2Server(("127.0.0.1", 0), V2Handler, started=time.time())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_address[1])
        created = self.service.create_incident(
            ["evt-l2-1"], ANALYST, title="L2 HTTP fixture", severity="high")
        self.iid = created["incident"]["incident_id"]
        self.l2_path = "/api/v2/incidents/" + self.iid + "/l2"
        self.before = _hashes(self.root)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.env.stop()
        self.tmp.cleanup()

    def _auth(self, user="admin"):
        return "Basic " + base64.b64encode(f"{user}:pw".encode()).decode()

    def _request(self, path, *, user="admin", method="GET", body=None, csrf=None,
                 auth=True):
        headers = {"Authorization": self._auth(user)} if auth else {}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        if csrf:
            headers["X-CSRF-Token"] = csrf
        req = urllib.request.Request(self.base + path, data=data, headers=headers,
                                     method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    def _token(self, user="admin"):
        status, body = self._request("/api/v2/session", user=user)
        self.assertEqual(status, 200)
        return body["csrf_token"]

    def test_routes_gate_auth_csrf_role_and_use_session_identity(self):
        status, body = self._request(self.l2_path, user="viewer")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "not_started")
        status, body = self._request(self.l2_path + "/start", method="POST",
                                     body={}, auth=False)
        self.assertEqual(status, 401)
        status, body = self._request(self.l2_path + "/start", user="viewer", method="POST",
                                     body={}, csrf=self._token("viewer"))
        self.assertEqual(status, 403)
        status, body = self._request(self.l2_path + "/start", method="POST", body={})
        self.assertEqual(status, 403)
        status, body = self._request(self.l2_path + "/start", method="POST",
                                     body={"analyst": "viewer"}, csrf=self._token())
        self.assertEqual(status, 200)
        self.assertEqual(body["state"], "l2_pending")
        self.assertEqual(body["started_by"], "admin")
        audit = self._request(self.l2_path)[1]["audit"]
        self.assertTrue(any(r["actor"] == "admin" and r["actor_type"] == "human"
                            for r in audit))
        self.assertFalse(any(r["actor"] == "viewer" for r in audit))

    def test_decision_evidence_fulfill_and_recovery_never_touch_other_stores(self):
        token = self._token()
        self.assertEqual(self._request(self.l2_path + "/start", method="POST",
                                       body={}, csrf=token)[0], 200)
        status, body = self._request(self.l2_path + "/decisions", user="analyst",
                                     method="POST", csrf=self._token("analyst"),
                                     body={"decision": "accept_ai", "rationale": "advisory only",
                                           "analyst": "admin"})
        self.assertEqual(status, 200)
        self.assertEqual(body["state"], "l2_in_progress")
        status, req = self._request(self.l2_path + "/evidence-requests", user="analyst",
                                    method="POST", csrf=self._token("analyst"),
                                    body={"type": "authorization_record",
                                          "reason": "need signed change ticket",
                                          "related_hypothesis": "H1",
                                          "expected_value": "stored authorization ref",
                                          "priority": "high"})
        self.assertEqual(status, 200)
        self.assertEqual(req["requested_by"], "analyst")
        status, _ = self._request(
            self.l2_path + "/evidence-requests/" + req["request_id"] + "/fulfill",
            user="analyst", method="POST", csrf=self._token("analyst"),
            body={"evidence_ref": "evt-l2-1", "rationale": "linked existing stored ref"})
        self.assertEqual(status, 200)
        status, final = self._request(self.l2_path)
        self.assertEqual(status, 200)
        self.assertEqual(final["state"], "l2_in_progress")
        self.assertIn("## 1. Executive Summary", final["report"])
        self.assertTrue(all(r["actor_type"] in ("human", "system") for r in final["audit"]))
        self.assertEqual(_hashes(self.root)["v2/incidents.jsonl"],
                         self.before["v2/incidents.jsonl"])
        self.assertEqual(_hashes(self.root)["ingest.jsonl"],
                         self.before["ingest.jsonl"])
        changed = {p for p, digest in _hashes(self.root).items()
                   if digest != self.before.get(p)}
        self.assertEqual(changed, {"v2/" + INVESTIGATION_FILE, "v2/" + AUDIT_FILE})
        self.assertFalse(any("soar" in name for name in _hashes(self.root)))


class L2UiIntegrationTests(unittest.TestCase):
    def test_l2_is_inside_incident_view_and_has_no_response_controls(self):
        source = (ROOT / "dashboard_v2" / "ui.py").read_text(encoding="utf-8")
        self.assertIn("'<div id=\"l2Panel\"></div>'", source)
        self.assertIn("loadL2(id);", source)
        self.assertIn("async function loadL2(id)", source)
        self.assertIn("function vL2(d,id)", source)
        self.assertIn("post('/decisions'", source)
        self.assertIn("post('/evidence-requests'", source)
        self.assertIn("no calibrated probability", source)
        self.assertIn("not tamper-proof", source)
        l2_section = source.split("async function loadL2(id)", 1)[1].split("async function boot()", 1)[0]
        self.assertNotIn("/soar/execute", l2_section)
        self.assertNotIn("firewall", l2_section.lower())


if __name__ == "__main__":
    unittest.main()
