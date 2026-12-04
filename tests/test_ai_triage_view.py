import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import sys
sys.path.insert(0, str(ROOT))

from dashboard_v2.data import DataReader, _triage_view

AI_ROW = {
    "event_id": "evt-ai", "verdict": "fp", "fp_probability": 0.93,
    "reason": "Generic FIM cache churn",
    "engine": "llm", "model": "deepseek-v4.1-flash-free",
    "scored_at": "2026-11-23T01:25:25+00:00", "reused": True,
    "assessment": {
        "advisory_only": True, "ai_decision": "fp", "verdict": "False Positive",
        "confidence_score": 0.93,
        "attack_description": "Browser cache write under AppData, normal churn",
    },
}
ALERT = {
    "event_id": "evt-ai", "timestamp": "2026-11-23T01:23:51+00:00",
    "rule": {"id": "550", "level": 7, "description": "Integrity checksum changed.",
             "groups": ["ossec", "syscheck"]},
    "indicators": {"ip": ["192.0.2.3"], "domain": [], "hash": []},
    "enrichment": [],
}


class AiTriageViewTest(unittest.TestCase):
    def test_nested_assessment_fields_are_exposed(self):
        view = _triage_view(AI_ROW)
        self.assertEqual(view["ai_decision"], "fp")
        self.assertEqual(view["verdict_label"], "False Positive")
        self.assertEqual(view["confidence"], 0.93)
        self.assertIn("Browser cache write", view["triage_reason"])
        self.assertEqual(view["engine"], "llm")
        self.assertEqual(view["source"], "triage.jsonl")
        self.assertTrue(view["advisory_only"])

    def test_legacy_verdict_is_normalized(self):
        view = _triage_view({"event_id": "e1", "verdict": "true_positive",
                             "triage_reason": "confirmed", "fp_probability": 0.1})
        self.assertEqual(view["ai_decision"], "tp")
        self.assertEqual(view["verdict_label"], "True Positive")
        self.assertEqual(view["confidence"], 0.9)
        self.assertEqual(view["triage_reason"], "confirmed")

    def test_event_detail_returns_the_mapped_triage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "feed.jsonl").write_text(json.dumps(ALERT) + "\n", encoding="utf-8")
            (root / "triage.jsonl").write_text(json.dumps(AI_ROW) + "\n", encoding="utf-8")
            detail = DataReader(root).event("evt-ai")
        self.assertIsNotNone(detail)
        self.assertEqual(detail["triage"]["ai_decision"], "fp")
        self.assertEqual(detail["triage"]["confidence"], 0.93)
        self.assertIn("Browser cache write", detail["triage"]["triage_reason"])

    def test_trace_follows_stored_triage_decision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "feed.jsonl").write_text(json.dumps(ALERT) + "\n", encoding="utf-8")
            (root / "triage.jsonl").write_text(json.dumps(AI_ROW) + "\n", encoding="utf-8")
            trace = DataReader(root).trace("evt-ai")
        self.assertTrue(trace["trace"]["links"]["ai"])
        self.assertTrue(trace["trace"]["links"]["threat_intel"])
        self.assertEqual(trace["trace"]["threat_intelligence"][0]["indicator"], "192.0.2.3")
        row = trace["trace"]["ai"][0]
        self.assertEqual(row["mode"], "stored triage decision")
        self.assertIn("False Positive", row["answer"])
        self.assertIn("0.93", row["answer"])
        self.assertEqual(row["references"], ["evt-ai"])
        self.assertFalse(trace["trace"]["links"]["soar"])


if __name__ == "__main__":
    unittest.main()
