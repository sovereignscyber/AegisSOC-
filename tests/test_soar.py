#!/usr/bin/env python3
"""Contract tests for the custom SOAR core (stdlib unittest, no external state)."""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engines"))

import soar  # noqa: E402

T0 = 1_800_000_000.0  # fixed clock so expiry tests are deterministic


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.store = soar.Store(self.dir / "soar.db", hmac_key="test-key")
        # LIFO: the temp dir must outlive the open SQLite handle
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.store.close)

    def requested(self, action="notify_analyst", target="192.0.2.10",
                  incident="inc-1", params=None, evidence=("evt-1",), now=T0):
        return self.store.request_action(
            incident_id=incident, action=action, target=target,
            params=params or {}, evidence_ids=evidence, proposed_by="analyst", now=now,
        )

    def approved(self, **kw):
        row = self.requested(**kw)
        self.store.approve(row["action_id"], approver="owner", ttl_s=600, now=T0)
        return row["action_id"]


class TestApprovalBinding(Base):
    def test_unknown_action_rejected(self):
        with self.assertRaises(soar.SoarError):
            self.requested(action="run_shell")

    def test_evidence_required(self):
        with self.assertRaises(soar.SoarError):
            self.requested(evidence=())

    def test_ai_may_not_approve(self):
        row = self.requested()
        for actor in ("AI", "aegis-ai", "assistant"):
            with self.assertRaises(soar.SoarError):
                self.store.approve(row["action_id"], approver=actor, now=T0)

    def test_cannot_execute_before_approval(self):
        row = self.requested()
        with self.assertRaises(soar.SoarError):
            self.store.execute(row["action_id"], dry_run=False, now=T0)

    def test_expired_approval_refused(self):
        aid = self.approved()
        with self.assertRaises(soar.SoarError) as ctx:
            self.store.execute(aid, dry_run=False, now=T0 + 601)
        self.assertIn("expired", str(ctx.exception))

    def test_params_change_breaks_binding(self):
        aid = self.approved(action="block_ip_host", target="192.0.2.10", params={"ttl_s": 3600})
        self.store.db.execute("UPDATE actions SET params=? WHERE action_id=?",
                              (soar.canonical({"ttl_s": 0}), aid))
        self.store.db.commit()
        with self.assertRaises(soar.SoarError) as ctx:
            self.store.execute(aid, dry_run=False, now=T0)
        self.assertIn("no longer matches", str(ctx.exception))

    def test_approval_is_single_use(self):
        aid = self.approved()
        self.assertEqual(self.store.execute(aid, dry_run=False, now=T0)["status"], "verified")
        with self.assertRaises(soar.SoarError) as ctx:
            self.store.execute(aid, dry_run=False, now=T0 + 1)
        self.assertIn("already used", str(ctx.exception))

    def test_tampered_approval_signature_refused(self):
        aid = self.approved()
        self.store.db.execute("UPDATE approvals SET approver='someone-else' WHERE action_id=?", (aid,))
        self.store.db.commit()
        with self.assertRaises(soar.SoarError) as ctx:
            self.store.execute(aid, dry_run=False, now=T0)
        self.assertIn("signature", str(ctx.exception))


class TestTargets(Base):
    def test_protected_target_refused_before_execution(self):
        aid = self.approved(action="block_ip_host", target="192.0.2.100", params={"ttl_s": 60})
        calls = []
        with self.assertRaises(soar.SoarError) as ctx:
            self.store.execute(aid, dry_run=False, executor=lambda row: calls.append(row),
                               now=T0)
        self.assertIn("protected", str(ctx.exception))
        self.assertEqual(calls, [], "executor must not be called for a protected target")

    def test_block_requires_literal_ip(self):
        with self.assertRaises(soar.SoarError):
            self.requested(action="block_ip_host", target="attacker.example")

    def test_is_protected_reads_asset_list(self):
        self.assertTrue(soar.is_protected("192.0.2.200"))
        self.assertTrue(soar.is_protected("127.0.0.1"))
        self.assertFalse(soar.is_protected("198.51.100.9"))
        self.assertFalse(soar.is_protected("not-an-ip"))


class TestExecution(Base):
    def test_dry_run_changes_nothing_and_keeps_approval(self):
        aid = self.approved()
        out = self.store.execute(aid, dry_run=True, now=T0)
        self.assertEqual(out["status"], "dry_run")
        self.assertEqual(self.store.get(aid)["state"], "approved")
        self.assertIsNone(self.store._approval(aid)["used_at"])
        line = self.store.audit_lines()[-1]
        self.assertEqual(line["event"], "dry_run")
        self.assertEqual(line["execution_result"], "not executed (dry-run)")
        # the approval is still usable for a real run
        self.assertEqual(self.store.execute(aid, dry_run=False, now=T0)["status"], "verified")

    def test_mutating_action_without_executor_fails_closed(self):
        aid = self.approved(action="block_ip_host", target="198.51.100.9", params={"ttl_s": 60})
        out = self.store.execute(aid, dry_run=False, now=T0)
        self.assertEqual(out["status"], "failed")
        self.assertIn("no executor", out["error"])
        self.assertEqual(self.store.get(aid)["state"], "failed")

    def test_verified_only_after_read_back(self):
        aid = self.approved(action="block_ip_host", target="198.51.100.9", params={"ttl_s": 60})
        out = self.store.execute(
            aid, dry_run=False, now=T0,
            executor=lambda row: {"ok": True, "detail": "nft element added"},
            verifier=lambda row: (True, "read-back: element present"),
        )
        self.assertEqual(out["status"], "verified")
        self.assertEqual(out["verification_result"], "read-back: element present")

    def test_failed_verification_rolls_back(self):
        aid = self.approved(action="block_ip_host", target="198.51.100.9", params={"ttl_s": 60})
        rolled = []
        out = self.store.execute(
            aid, dry_run=False, now=T0,
            executor=lambda row: {"ok": True, "detail": "applied"},
            verifier=lambda row: (False, "read-back: element absent"),
            rollback=lambda row: rolled.append(row) or True,
        )
        self.assertEqual(out["status"], "failed")
        self.assertEqual(out["rollback_status"], "rolled_back")
        self.assertEqual(len(rolled), 1)

    def test_rollback_failure_is_reported(self):
        aid = self.approved(action="block_ip_host", target="198.51.100.9", params={"ttl_s": 60})
        out = self.store.execute(
            aid, dry_run=False, now=T0,
            executor=lambda row: {"ok": True, "detail": "applied"},
            verifier=lambda row: (False, "read-back: wrong"),
            rollback=lambda row: False,
        )
        self.assertEqual(out["rollback_status"], "rollback_failed")

    def test_executor_exception_does_not_lose_audit(self):
        aid = self.approved(action="block_ip_host", target="198.51.100.9", params={"ttl_s": 60})
        def boom(row):
            raise RuntimeError("nft missing")
        out = self.store.execute(aid, dry_run=False, now=T0, executor=boom)
        self.assertEqual(out["status"], "failed")
        self.assertIn("RuntimeError", self.store.get(aid)["exec_result"])
        self.assertEqual(self.store.audit_lines()[-1]["event"], "failed")


class TestIdempotencyAndLimits(Base):
    def test_duplicate_request_returns_same_action(self):
        first = self.requested()
        second = self.requested()
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        self.assertEqual(first["action_id"], second["action_id"])

    def test_rate_limit_enforced(self):
        for i in range(soar.MAX_ACTIONS_PER_HOUR):
            self.assertEqual(self.store.execute(self.approved(incident=f"inc-{i}"),
                                                dry_run=False, now=T0)["status"], "verified")
        aid = self.approved(incident="inc-over")
        with self.assertRaises(soar.SoarError) as ctx:
            self.store.execute(aid, dry_run=False, now=T0)
        self.assertIn("rate limit", str(ctx.exception))


class TestReconcile(Base):
    def test_interrupted_job_verified_by_read_back(self):
        aid = self.approved(action="block_ip_host", target="198.51.100.9", params={"ttl_s": 60})
        self.store.db.execute("UPDATE actions SET state='executing', started_at=? WHERE action_id=?",
                              (T0 - 900, aid))
        self.store.db.commit()
        out = self.store.reconcile(verifier=lambda row: (True, "element present"), now=T0)
        self.assertEqual(out[0]["status"], "verified")

    def test_interrupted_job_without_effect_fails(self):
        aid = self.approved(action="block_ip_host", target="198.51.100.9", params={"ttl_s": 60})
        self.store.db.execute("UPDATE actions SET state='executing', started_at=? WHERE action_id=?",
                              (T0 - 900, aid))
        self.store.db.commit()
        out = self.store.reconcile(verifier=lambda row: (False, "element absent"), now=T0)
        self.assertEqual(out[0]["status"], "failed")
        self.assertEqual(self.store.audit_lines()[-1]["event"], "reconciled")

    def test_fresh_executing_row_is_left_alone(self):
        aid = self.approved()
        self.store.db.execute("UPDATE actions SET state='executing', started_at=? WHERE action_id=?",
                              (T0 - 5, aid))
        self.store.db.commit()
        self.assertEqual(self.store.reconcile(verifier=lambda row: (True, "x"), now=T0), [])

    def test_reconcile_without_verifier_makes_no_claim(self):
        aid = self.approved()
        self.store.db.execute("UPDATE actions SET state='executing', started_at=? WHERE action_id=?",
                              (T0 - 900, aid))
        self.store.db.commit()
        out = self.store.reconcile(now=T0)
        self.assertEqual(out[0]["status"], "needs_verifier")
        self.assertEqual(self.store.get(aid)["state"], "executing")


class TestAudit(Base):
    def test_seven_mandatory_fields_present(self):
        aid = self.approved()
        self.store.execute(aid, dry_run=False, now=T0)
        line = self.store.audit_lines()[-1]
        for field in ("incident_ref", "evidence_ids", "proposed_action", "approval",
                      "execution_result", "verification_result", "rollback_status"):
            self.assertIn(field, line)
        self.assertEqual(line["incident_ref"], "inc-1")
        self.assertEqual(line["evidence_ids"], ["evt-1"])
        self.assertTrue(line["approval"].startswith("apr-"))

    def test_audit_is_append_only(self):
        aid = self.approved()
        before = self.store.audit_lines()
        self.store.execute(aid, dry_run=True, now=T0)
        after = self.store.audit_lines()
        self.assertEqual(after[:len(before)], before)
        self.assertEqual(len(after), len(before) + 1)

    def test_no_secret_material_in_audit(self):
        aid = self.approved()
        self.store.execute(aid, dry_run=False, now=T0)
        blob = (self.dir / "soar.audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("test-key", blob)
        self.assertNotIn(self.store.key.decode(), blob)


class TestSchema(Base):
    def test_states_match_repository_spec(self):
        self.assertEqual(
            soar.STATES,
            ("detected", "analyzing", "recommended", "pending_approval", "approved",
             "executing", "pending_verification", "verified", "failed", "expired",
             "rejected"),
        )

    def test_describe_reports_not_deployed(self):
        info = self.store.describe()
        self.assertEqual(info["schema"], "aegis.soar.v1")
        self.assertEqual(info["default_mode"], "dry_run")
        self.assertFalse(info["deployed"])
        self.assertIn("block_ip_host", info["actions"])


def event(**over):
    base = {
        "schema": "aegis.event.v1", "event_id": "evt-1",
        "timestamp": "2026-11-18T00:00:00Z",
        "source_type": "network", "event_type": "alert",
        "severity": {"level": 12, "label": "critical"},
        "src_ip": "203.0.113.9", "dst_ip": "192.0.2.100", "dst_port": 22,
    }
    base.update(over)
    return base


DETECTION = {
    "schema": "aegis.detection.v1", "detection_id": "det-1",
    "name": "ssh_bruteforce", "severity": "critical",
    "mitre": [{"id": "T1110", "name": "Brute Force"}],
    "evidence": ["net:1", "net:2"],
}


def playbook(**over):
    base = {
        "playbook_id": "ssh-brute", "version": "1.0.0",
        "description": "triage ssh brute force",
        "match": {"detection_names": ["ssh_bruteforce"], "severity_min": "high"},
        "steps": [
            {"action": "notify_analyst", "target": "{dst_ip}",
             "params": {"channel": "soc"}},
            {"action": "block_ip_host", "target": "{src_ip}",
             "params": {"ttl_s": 3600}},
        ],
        "ttl_s": 600,
    }
    base.update(over)
    return base


class PlaybookBase(Base):
    def setUp(self):
        super().setUp()
        self.store.register_playbook(playbook(), now=T0)


class TestPlaybookValidation(PlaybookBase):
    def test_valid_playbook_is_normalized(self):
        out = self.store.register_playbook(playbook(version="1.0.1"), now=T0)
        self.assertEqual(out["ttl_s"], 600)
        self.assertEqual(len(out["steps"]), 2)
        self.assertFalse(out["duplicate"])

    def test_identical_registration_is_a_duplicate(self):
        self.assertTrue(self.store.register_playbook(playbook(), now=T0)["duplicate"])

    def test_same_version_different_body_is_refused(self):
        with self.assertRaises(soar.SoarError):
            self.store.register_playbook(
                playbook(description="changed"), now=T0)

    def test_unknown_keys_rejected(self):
        for broken in (playbook(extra=1),
                       playbook(match={"event_types": ["alert"], "typo": True}),
                       playbook(steps=[{"action": "notify_analyst", "shell": "id"}])):
            with self.assertRaises(soar.SoarError):
                soar.validate_playbook(broken)

    def test_identifier_version_and_ttl_rules(self):
        bad = [
            playbook(playbook_id="Bad_ID"),
            playbook(playbook_id="a"),
            playbook(version="1.0"),
            playbook(ttl_s=30),
            playbook(ttl_s=10 ** 9),
            playbook(ttl_s=True),
        ]
        for broken in bad:
            with self.assertRaises(soar.SoarError):
                soar.validate_playbook(broken)

    def test_step_limits_and_actions(self):
        broken = [
            playbook(steps=[]),
            playbook(steps=[{"action": "run_shell"}]),
            playbook(steps=[{"action": "notify_analyst"}] * (soar.MAX_STEPS + 1)),
            playbook(steps=[{"action": "notify_analyst", "target": "{unknown}"}]),
            playbook(steps=[{"action": "notify_analyst", "target": "{src_ip"}]),
            playbook(steps=[{"action": "block_ip_host", "target": "attacker.example"}]),
        ]
        for broken in broken:
            with self.assertRaises(soar.SoarError):
                soar.validate_playbook(broken)

    def test_empty_match_rejected(self):
        with self.assertRaises(soar.SoarError):
            soar.validate_playbook(playbook(match={}))


class TestTrigger(PlaybookBase):
    def test_dry_run_is_the_default_and_materializes_no_action(self):
        out = self.store.trigger_event(event(), detection=DETECTION, now=T0)
        self.assertEqual(out["status"], "dry_run")
        self.assertTrue(out["dry_run"])
        self.assertEqual(self.store.db.execute(
            "SELECT COUNT(*) AS n FROM actions").fetchone()["n"], 0)
        self.assertEqual(self.store.db.execute(
            "SELECT COUNT(*) AS n FROM run_steps WHERE action_id IS NULL").fetchone()["n"], 2)
        incident = self.store.incident(out["incident_id"])
        self.assertEqual(incident["state"], "analyzing")
        self.assertEqual(self.store.run(out["run_id"])["state"], "recommended")

    def test_real_trigger_creates_pending_approval_actions(self):
        out = self.store.trigger_event(event(), detection=DETECTION,
                                       now=T0, dry_run=False)
        self.assertEqual(out["status"], "triggered")
        self.assertEqual(out["state"], "pending_approval")
        actions = self.store.history(incident_id=out["incident_id"])["actions"]
        self.assertEqual(len(actions), 2)
        self.assertTrue(all(a["state"] == "pending_approval" for a in actions))
        self.assertIn("203.0.113.9", [a["target"] for a in actions])
        self.assertEqual(
            self.store.incident(out["incident_id"])["state"], "pending_approval")

    def test_dry_run_does_not_block_a_later_real_run(self):
        first = self.store.trigger_event(event(), detection=DETECTION, now=T0)
        second = self.store.trigger_event(event(), detection=DETECTION,
                                          now=T0, dry_run=False)
        self.assertNotEqual(first["run_id"], second["run_id"])
        self.assertFalse(second["duplicate"])
        self.assertEqual(second["status"], "triggered")

    def test_duplicate_trigger_is_idempotent(self):
        first = self.store.trigger_event(event(), detection=DETECTION,
                                         now=T0, dry_run=False)
        second = self.store.trigger_event(event(), detection=DETECTION,
                                          now=T0, dry_run=False)
        self.assertEqual(second["status"], "duplicate")
        self.assertEqual(first["run_id"], second["run_id"])
        self.assertEqual(self.store.db.execute(
            "SELECT COUNT(*) AS n FROM runs").fetchone()["n"], 1)
        self.assertEqual(self.store.db.execute(
            "SELECT COUNT(*) AS n FROM actions").fetchone()["n"], 2)

    def test_no_match_leaves_incident_detected(self):
        out = self.store.trigger_event(
            event(event_id="evt-other", event_type="dns",
                  source_type="network", severity={"level": 4, "label": "low"}),
            detection=None, now=T0)
        self.assertEqual(out["status"], "no_match")
        self.assertEqual(self.store.incident(out["incident_id"])["state"], "detected")

    def test_condition_mismatch_reasons(self):
        pb = soar.validate_playbook(playbook())
        cases = [
            (event(), None, "detection_name"),
            (event(severity={"level": 4, "label": "low"}), DETECTION, "severity"),
        ]
        for ev, det, reason in cases:
            self.assertEqual(soar.match_playbook(pb, ev, det)["reason"], reason)

    def test_match_on_internal_and_mitre_conditions(self):
        pb = soar.validate_playbook(playbook(match={
            "event_types": ["alert"], "source_types": ["network"],
            "severity_min": "high", "require_mitre": True,
            "src_internal": False, "dst_internal": True}))
        self.assertTrue(soar.match_playbook(pb, event(), DETECTION)["matched"])
        self.assertFalse(soar.match_playbook(pb, event(), None)["matched"])

    def test_missing_event_id_rejected(self):
        with self.assertRaises(soar.SoarError):
            self.store.trigger_event(event(event_id=""), detection=DETECTION, now=T0)

    def test_rendered_target_requires_the_token_value(self):
        self.store.register_playbook(playbook(
            playbook_id="dns-beacon", version="1.0.0",
            match={"event_types": ["dns"]},
            steps=[{"action": "notify_analyst", "target": "{detection_id}"}],
            ttl_s=600), now=T0)
        with self.assertRaises(soar.SoarError):
            self.store.trigger_event(
                event(event_id="evt-dns", event_type="dns"),
                detection=None, now=T0, dry_run=False)


class TestRunLifecycle(PlaybookBase):
    def _real_run(self):
        out = self.store.trigger_event(event(), detection=DETECTION,
                                       now=T0, dry_run=False)
        return out

    def _approve_all(self, incident_id):
        actions = self.store.history(incident_id=incident_id)["actions"]
        for row in actions:
            self.store.approve(row["action_id"], approver="owner", ttl_s=600, now=T0)
        return [row["action_id"] for row in actions]

    def test_run_verified_only_when_every_action_verified(self):
        out = self._real_run()
        ids = self._approve_all(out["incident_id"])
        self.assertEqual(self.store.run(out["run_id"])["state"], "approved")
        self.store.execute(ids[0], dry_run=False, now=T0)
        self.assertEqual(self.store.run(out["run_id"])["state"], "approved")
        self.store.execute(ids[1], dry_run=False, now=T0,
                           executor=lambda row: {"ok": True, "detail": "blocked"},
                           verifier=lambda row: (True, "read-back: element present"))
        run = self.store.run(out["run_id"])
        self.assertEqual(run["state"], "verified")
        self.assertEqual(self.store.incident(out["incident_id"])["state"], "verified")

    def test_failed_action_makes_the_run_failed(self):
        out = self._real_run()
        ids = self._approve_all(out["incident_id"])
        self.store.execute(ids[0], dry_run=False, now=T0)
        self.store.execute(ids[1], dry_run=False, now=T0)  # no executor -> failed
        self.assertEqual(self.store.run(out["run_id"])["state"], "failed")
        self.assertEqual(self.store.incident(out["incident_id"])["state"], "failed")

    def test_terminal_action_cannot_be_executed_again(self):
        aid = self.approved()
        self.store.execute(aid, dry_run=False, now=T0)
        with self.assertRaises(soar.SoarError) as ctx:
            self.store.execute(aid, dry_run=False, now=T0)
        # the single-use approval is refused before the terminal-state check
        self.assertIn("approval already used", str(ctx.exception))
        self.assertEqual(self.store.get(aid)["state"], "verified")

    def test_terminal_incident_refuses_new_actions_and_triggers(self):
        out = self._real_run()
        ids = self._approve_all(out["incident_id"])
        for aid in ids:
            self.store.execute(aid, dry_run=False, now=T0,
                               executor=lambda row: {"ok": True},
                               verifier=lambda row: (True, "ok"))
        self.assertEqual(self.store.incident(out["incident_id"])["state"], "verified")
        with self.assertRaises(soar.SoarError):
            self.store.trigger_event(event(), detection=DETECTION, now=T0)
        with self.assertRaises(soar.SoarError):
            self.store.request_action(incident_id=out["incident_id"],
                                      action="notify_analyst", target="x",
                                      evidence_ids=["e"], now=T0)


class TestExpiryAndRecovery(PlaybookBase):
    def test_sweep_expires_run_and_incident_once(self):
        out = self.store.trigger_event(event(), detection=DETECTION, now=T0)
        first = self.store.sweep_expired(now=T0 + 601)
        self.assertEqual(first["runs"], [out["run_id"]])
        self.assertEqual(first["incidents"], [out["incident_id"]])
        self.assertEqual(self.store.run(out["run_id"])["state"], "expired")
        self.assertEqual(self.store.incident(out["incident_id"])["state"], "expired")
        second = self.store.sweep_expired(now=T0 + 601)
        self.assertEqual(second, {"actions": [], "runs": [], "incidents": []})

    def test_sweep_expires_unused_approval_and_blocks_execution(self):
        aid = self.approved()
        swept = self.store.sweep_expired(now=T0 + 601)
        self.assertEqual(swept["actions"], [aid])
        self.assertEqual(self.store.get(aid)["state"], "expired")
        with self.assertRaises(soar.SoarError) as ctx:
            self.store.execute(aid, dry_run=False, now=T0 + 601)
        self.assertIn("approval expired", str(ctx.exception))

    def test_sweep_leaves_used_and_fresh_approvals_alone(self):
        fresh = self.approved(incident="inc-fresh")
        swept = self.store.sweep_expired(now=T0 + 60)
        self.assertEqual(swept["actions"], [])
        self.assertEqual(self.store.get(fresh)["state"], "approved")

    def test_expired_run_blocks_its_action(self):
        out = self.store.trigger_event(event(), detection=DETECTION,
                                       now=T0, dry_run=False)
        actions = self.store.history(incident_id=out["incident_id"])["actions"]
        self.store.approve(actions[0]["action_id"], approver="owner", now=T0)
        self.store.db.execute("UPDATE runs SET expires_at=? WHERE run_id=?",
                              (T0 - 1, out["run_id"]))
        self.store.db.commit()
        self.store.sweep_expired(now=T0)
        with self.assertRaises(soar.SoarError) as ctx:
            self.store.execute(actions[0]["action_id"], dry_run=False, now=T0)
        self.assertIn("expired", str(ctx.exception))

    def test_reopen_recovers_runs_and_audit_chain(self):
        out = self.store.trigger_event(event(), detection=DETECTION, now=T0)
        self.store.close()
        reopened = soar.Store(self.dir / "soar.db", hmac_key="test-key")
        self.addCleanup(reopened.close)
        self.store = reopened
        self.assertEqual(self.store.run(out["run_id"])["state"], "recommended")
        self.assertTrue(self.store.verify_audit()["ok"])
        self.assertEqual(
            self.store.history(incident_id=out["incident_id"])["incident"]["state"],
            "analyzing")


class TestAuditIntegrity(Base):
    def test_chain_verifies_and_links_every_line(self):
        aid = self.approved()
        self.store.execute(aid, dry_run=False, now=T0)
        result = self.store.verify_audit()
        self.assertTrue(result["ok"])
        lines = self.store.audit_lines()
        self.assertEqual(result["lines"], len(lines))
        self.assertEqual(lines[0]["prev_hash"], soar.GENESIS_HASH)
        for before, after in zip(lines, lines[1:]):
            self.assertEqual(after["prev_hash"], before["line_hash"])

    def test_tampering_with_a_line_is_detected(self):
        aid = self.approved()
        self.store.execute(aid, dry_run=False, now=T0)
        path = self.dir / "soar.audit.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        broken = json.loads(lines[1])
        broken["actor"] = "someone-else"
        lines[1] = json.dumps(broken, sort_keys=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        result = self.store.verify_audit()
        self.assertFalse(result["ok"])
        self.assertEqual(result["broken_at"], 1)
        self.assertEqual(result["reason"], "line_hash mismatch")

    def test_truncated_tail_line_keeps_the_chain_appendable(self):
        aid = self.approved()
        self.store.execute(aid, dry_run=False, now=T0)
        path = self.dir / "soar.audit.jsonl"
        original = path.read_bytes()
        path.write_bytes(original + b'{"torn":')
        second = self.approved(incident="inc-2")
        self.store.execute(second, dry_run=True, now=T0)
        self.assertFalse(self.store.verify_audit()["ok"])
        last = path.read_text(encoding="utf-8").splitlines()[-1]
        self.assertEqual(json.loads(last)["event"], "dry_run")
        self.assertEqual(len(json.loads(last)["line_hash"]), 64)

    def test_two_connections_share_idempotency(self):
        other = soar.Store(self.dir / "soar.db", hmac_key="test-key")
        self.addCleanup(other.close)
        first = self.requested()
        second = other.request_action(
            incident_id="inc-1", action="notify_analyst", target="192.0.2.10",
            evidence_ids=["evt-1"], proposed_by="analyst", now=T0)
        self.assertTrue(second["duplicate"])
        self.assertEqual(first["action_id"], second["action_id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)