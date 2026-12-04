#!/usr/bin/env python3
"""Tests for the grounded SOC Copilot. Fixtures are synthetic unit-test data,
not a demonstration of live integration; one smoke test reads the real stores."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engines"))
from ai_provider import ProviderResult  # noqa: E402
import soc_chatbot as sc  # noqa: E402

NOW = datetime.now(timezone.utc)


def ts(hours_ago: float) -> str:
    return (NOW - timedelta(hours=hours_ago)).isoformat()


def write(path: Path, rows: list[dict]):
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


class ReplyProvider:
    provider, model = "fake", "fake-1"

    def __init__(self, text="Findings: none. Evidence: none."):
        self.text = text
        self.calls = []

    def complete(self, system, user, *, timeout_s=None):
        self.calls.append({"system": system, "user": user})
        return ProviderResult(self.text, self.provider, self.model, 1)


class FailProvider:
    provider, model = "fake", "fake-1"

    def complete(self, system, user, *, timeout_s=None):
        return ProviderResult("", self.provider, self.model, 1, error="http_error")


class CooldownProvider:
    provider, model = "fake", "fake-1"

    def complete(self, system, user, *, timeout_s=None):
        return ProviderResult("", self.provider, self.model, 0, error="cooldown")


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        write(self.root / "feed.jsonl", [
            {"event_id": "a" * 32, "incident_key": "k1", "forwarded_at": ts(2),
             "rule": {"id": "100106", "level": 10, "description": "SSH brute force"},
             "agent": {"name": "ubuntu-web"}, "asset": {"source": {"ip": "198.51.100.5"}},
             "timestamps": {"alert_utc": ts(2)}},
            {"event_id": "b" * 32, "forwarded_at": ts(100),
             "rule": {"id": "100300", "level": 14, "description": "old event"},
             "agent": {"name": "ubuntu-web"}},
        ])
        write(self.root / "ingest.jsonl", [
            {"event_id": "a" * 32, "forwarded_at": ts(2),
             "rule": {"id": "100106", "level": 10, "description": "duplicate"},
             "agent": {"name": "ubuntu-web"}},
        ])
        write(self.root / "triage.jsonl", [
            {"event_id": "a" * 32, "timestamp": ts(2), "verdict": "review",
             "rule_id": "100106", "engine": "ai", "reason": "repeated failed logins"},
        ])
        write(self.root / "incidents.jsonl", [
            {"incident_id": "11111111-2222", "title": "Brute force", "status": "open",
             "created_at": ts(1)},
        ])
        write(self.root / "decisions.jsonl", [
            {"event_id": "a" * 32, "decision": "approve", "ts": ts(1)},
        ])
        write(self.root / "manual-actions.jsonl", [
            {"event_id": "a" * 32, "action": "escalate-l2", "ts": ts(1)},
        ])
        self.store = sc.Store(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def intent(self, **kw):
        base = dict(kind="general", window_hours=24)
        base.update(kw)
        return sc.Intent(**base)

    def test_rejects_non_allowlisted_file(self):
        with self.assertRaises(sc.RetrievalError):
            self.store._path("../../etc/passwd")
        with self.assertRaises(sc.RetrievalError):
            self.store.query("drop_tables", intent=self.intent())

    def test_events_dedup_across_stores_and_time_window(self):
        items = self.store.query("events", intent=self.intent())
        refs = [e.record["event_id"] for e in items]
        self.assertEqual(refs.count("a" * 32), 1)
        self.assertNotIn("b" * 32, refs)  # 100h old, outside 24h

    def test_ip_and_rule_filters(self):
        items = self.store.query("events", intent=self.intent(ip="198.51.100.5"))
        self.assertTrue(items)
        self.assertEqual(items[0].record["event_id"], "a" * 32)
        items = self.store.query("events", intent=self.intent(rule_id="100106"))
        self.assertTrue(items)
        self.assertFalse(self.store.query("events", intent=self.intent(rule_id="999999")))

    def test_analytics_uses_actual_records(self):
        item = self.store.query("analytics", intent=self.intent())[0]
        d = item.record
        self.assertEqual(d["distinct_events"], 1)
        self.assertEqual(d["severity_distribution"], {"high": 1})
        self.assertEqual(d["verdict_distribution"], {"review": 1})
        self.assertEqual(d["pending_reviews"], 1)

    def test_timeline_merges_events_and_actions(self):
        items = self.store.query("timeline", intent=self.intent())
        ops = {e.operation for e in items}
        self.assertIn("events", ops)
        self.assertIn("decisions", ops)
        self.assertIn("manual_actions", ops)


class IntentTest(unittest.TestCase):
    def test_time_range_ip_rule_endpoint(self):
        i = sc.parse_intent("show brute force from 198.51.100.5 last 24 hours on ubuntu-web rule 100106")
        self.assertEqual(i.kind, "brute_force")
        self.assertEqual(i.window_hours, 24)
        self.assertEqual(i.ip, "198.51.100.5")
        self.assertEqual(i.rule_id, "100106")
        self.assertEqual(i.endpoint, "ubuntu-web")

    def test_kinds(self):
        cases = {
            "Which incidents are waiting for human approval?": "pending_reviews",
            "Show all incidents escalated to L2": "l2_escalations",
            "Give me the timeline of suspicious activity": "timeline",
            "Compare critical alerts this week and last week": "analytics",
            "Summarize the latest security incidents": "summary",
        }
        for q, kind in cases.items():
            with self.subTest(q=q):
                self.assertEqual(sc.parse_intent(q).kind, kind)


class CopilotTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        write(self.root / "feed.jsonl", [{
            "event_id": "c" * 32, "forwarded_at": ts(1),
            "rule": {"id": "100106", "level": 10, "description": "brute force"},
            "agent": {"name": "ubuntu-web"}, "asset": {"source": {"ip": "198.51.100.5"}},
        }])
        write(self.root / "triage.jsonl", [])

    def tearDown(self):
        self.tmp.cleanup()

    def test_ai_mode_cites_references_and_injection_defense(self):
        provider = ReplyProvider("Findings: one event [cccccccccccccccccccccccccccccccc].")
        bot = sc.Copilot(sc.Store(self.root), provider)
        ans = bot.ask("brute force last 24 hours")
        self.assertEqual(ans.mode, "ai")
        self.assertIn("c" * 32, ans.references)
        self.assertIn("UNTRUSTED", provider.calls[0]["system"])
        self.assertIn("Information unavailable", provider.calls[0]["system"])

    def test_incident_id_selects_incident_evidence(self):
        iid = "inc-" + "d" * 16
        write(self.root / "incidents.jsonl", [{
            "incident_id": iid, "title": "Brute force", "status": "open",
            "created_at": ts(1), "source_event_ids": ["c" * 32],
        }])
        bot = sc.Copilot(sc.Store(self.root), ReplyProvider("Findings: one incident."))
        ans = bot.ask(f"Analyze incident {iid}")
        self.assertEqual(ans.intent, "general")
        self.assertIn(iid, ans.references)
        self.assertTrue(any(r["data"].get("incident_id") == iid for r in ans.evidence))

    def test_answer_reports_model_that_generated_it(self):
        class RoutedProvider(ReplyProvider):
            def complete(self, system, user, **kwargs):
                return ProviderResult(self.text, self.provider, "fallback-model", 1)

        bot = sc.Copilot(sc.Store(self.root), RoutedProvider("Findings: one event."))
        self.assertEqual(bot.ask("brute force").model, "fallback-model")

    def test_provider_failure_is_labelled_evidence_only(self):
        bot = sc.Copilot(sc.Store(self.root), FailProvider())
        ans = bot.ask("brute force")
        self.assertEqual(ans.mode, "evidence-only")
        self.assertIn("Evidence-only summary", ans.answer)

    def test_failed_provider_has_no_misleading_success_metadata(self):
        bot = sc.Copilot(sc.Store(self.root), FailProvider())
        ans = bot.ask("brute force").to_dict()
        self.assertEqual(ans["provider_status"], "failed")
        self.assertEqual(ans["model"], "unavailable")
        self.assertEqual(ans["provider_error"], "http_error")
        self.assertNotIn("fake-1", str(ans["model"]))

    def test_successful_provider_reports_actual_model_and_latency(self):
        bot = sc.Copilot(sc.Store(self.root), ReplyProvider("Findings: one event."))
        ans = bot.ask("brute force").to_dict()
        self.assertEqual(ans["provider_status"], "success")
        self.assertEqual(ans["model"], "fake-1")
        self.assertIsInstance(ans["provider_latency_ms"], int)

    def test_cooldown_result_is_labelled_evidence_only(self):
        bot = sc.Copilot(sc.Store(self.root), CooldownProvider())
        ans = bot.ask("brute force")
        self.assertEqual(ans.mode, "evidence-only")
        self.assertIn("Evidence-only summary", ans.answer)

    def test_no_records_says_information_unavailable(self):
        bot = sc.Copilot(sc.Store(self.root), ReplyProvider())
        ans = bot.ask("investigate 203.0.113.99")
        self.assertEqual(ans.retrieved_count, 0)
        self.assertIn("Information unavailable", ans.answer)

    def test_secret_fields_redacted_from_evidence(self):
        write(self.root / "feed.jsonl", [{
            "event_id": "d" * 32, "forwarded_at": ts(1),
            "api_key": "SUPERSECRET", "nested": {"password": "hunter2"},
            "rule": {"id": "100106", "description": "ok"},
        }])
        bot = sc.Copilot(sc.Store(self.root), ReplyProvider())
        ans = bot.ask("brute force")
        blob = json.dumps(ans.evidence)
        self.assertNotIn("SUPERSECRET", blob)
        self.assertNotIn("hunter2", blob)
        # The whitelist drops those fields entirely; the redactor also masks them
        # when used on a full record.
        self.assertEqual(sc._redact({"api_key": "x"})["api_key"], "<redacted>")

    def test_conversation_history_bounded(self):
        bot = sc.Copilot(sc.Store(self.root), ReplyProvider())
        ans = bot.ask("brute force", conversation_id="conv-x")
        for _ in range(sc.MAX_HISTORY + 3):
            bot.ask("follow up", conversation_id="conv-x")
        self.assertEqual(ans.conversation_id, "conv-x")
        self.assertEqual(len(bot._conversations["conv-x"]), sc.MAX_HISTORY)


class RealDataSmokeTest(unittest.TestCase):
    """Reads the actual AegisSOC stores — no fabricated data."""

    def test_real_stores_return_grounded_references(self):
        root = Path(__file__).resolve().parents[1] / "triage-data"
        if not (root / "feed.jsonl").is_file():
            self.skipTest("no live triage-data present")
        bot = sc.Copilot(sc.Store(root))  # offline: no external call
        ans = bot.ask("summarize the latest security incidents")
        self.assertEqual(ans.mode, "evidence-only")
        self.assertGreater(ans.retrieved_count, 0)
        self.assertTrue(ans.references)
        self.assertTrue(all(isinstance(r, str) for r in ans.references))


if __name__ == "__main__":
    unittest.main()
