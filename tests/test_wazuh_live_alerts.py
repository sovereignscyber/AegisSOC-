import json
import tempfile
import unittest
from pathlib import Path

from dashboard_v2.data import DataReader


class WazuhLiveAlertsTest(unittest.TestCase):
    def test_counts_only_wazuh_webhook_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = [
                {"event_id": "a", "source": "wazuh"},
                {"event_id": "b", "source": "suricata"},
                {"event_id": "c", "source": "wazuh"},
            ]
            (Path(tmp) / "feed.jsonl").write_text(
                "\n".join(json.dumps(row) for row in rows) + "\n{partial\n",
                encoding="utf-8")
            result = DataReader(tmp).wazuh_live_alerts()
            self.assertTrue(result["available"])
            self.assertEqual(result["count"], 2)

    def test_missing_feed_is_empty_not_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = DataReader(tmp).wazuh_live_alerts()
            self.assertTrue(result["available"])
            self.assertEqual(result["count"], 0)


if __name__ == "__main__":
    unittest.main()
