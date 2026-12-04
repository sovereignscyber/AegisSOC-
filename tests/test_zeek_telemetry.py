import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class ZeekTelemetryTest(unittest.TestCase):
    def test_root_rules_do_not_require_absent_path_field(self):
        xml = (ROOT / "rules" / "101000-zeek.xml").read_text(encoding="utf-8")
        self.assertNotIn('<field name="_path">', xml)
        self.assertEqual(xml.count('<decoded_as>json</decoded_as>'), 8)
        for field in ("conn_state", "query", "method", "ssl_history",
                      "fuid", "note", "name", "auth_attempts"):
            self.assertIn(f'<field name="{field}" type="pcre2">.+</field>', xml)

    def test_suricata_dest_ip_is_normalized(self):
        import sys
        sys.path.insert(0, str(ROOT))
        from dashboard_v2.data import normalize
        row = {"data": {"src_ip": "192.0.2.200", "dest_ip": "8.8.8.8"},
               "rule": {"id": "100611", "groups": ["suricata", "ids"]}}
        event = normalize(row, "feed.jsonl")
        self.assertEqual(event["src_ip"], "192.0.2.200")
        self.assertEqual(event["dst_ip"], "8.8.8.8")

    def test_zeek_addresses_are_normalized(self):
        import sys
        sys.path.insert(0, str(ROOT))
        from dashboard_v2.data import normalize
        row = {"data": {"id": {"orig_h": "192.0.2.3",
                               "orig_p": "8100",
                               "resp_h": "192.0.2.100",
                               "resp_p": "57480"}},
               "rule": {"id": "101060", "groups": ["zeek", "network"]}}
        event = normalize(row, "feed.jsonl")
        self.assertEqual(event["src_ip"], "192.0.2.3")
        self.assertEqual(event["dst_ip"], "192.0.2.100")


if __name__ == "__main__":
    unittest.main()
