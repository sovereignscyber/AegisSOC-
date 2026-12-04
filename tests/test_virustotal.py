"""VirusTotal read-only lookup tests. No real key or network is used."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engines"))

import virustotal as vt  # noqa: E402


class ParseTests(unittest.TestCase):
    def test_detect_types(self):
        cases = {"8.8.8.8": "ip", "example.com": "domain",
                 "a" * 64: "hash", "b" * 40: "hash", "c" * 32: "hash",
                 "https://example.com/a?b=1": "url", "https://example.com": "url"}
        for value, expected in cases.items():
            with self.subTest(value=value[:20]):
                self.assertEqual(vt.detect_type(value), expected)

    def test_invalid_and_private_indicators_refused(self):
        for value in ("", "not a domain!", "192.0.2.10", "198.51.100.1", "xyz"):
            with self.subTest(value=value):
                with self.assertRaises(vt.VTError):
                    vt.detect_type(value)

    def test_url_normalization_and_identifier(self):
        canonical = vt.normalize_url("HTTPS://Example.COM:443/a?b=1#fragment")
        self.assertEqual(canonical, "https://example.com/a?b=1")
        ident = vt.url_identifier("https://example.com/a?b=1#fragment")
        self.assertTrue(ident)
        self.assertNotIn("=", ident)
        self.assertNotIn("#", canonical)

    def test_stats_parsed_without_inventing_missing_values(self):
        payload = {"data": {"type": "ip_address", "id": "8.8.8.8", "attributes": {
            "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 50,
                                    "undetected": 47},
            "reputation": 5, "last_analysis_date": 1700000000}}}
        result = vt.VTClient._parse(payload)
        self.assertEqual(result["verdict"], "malicious")
        self.assertEqual(result["threat_score"], 3.0)
        self.assertEqual(result["stats"]["undetected"], 47)
        self.assertIn("https://www.virustotal.com/gui/ip-address/8.8.8.8",
                      result["report_url"])
        empty = vt.VTClient._parse({"data": {"attributes": {}}})
        self.assertEqual(empty["verdict"], "unknown")
        self.assertIsNone(empty["threat_score"])


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.client = vt.VTClient("unit-test-key", env={"AEGIS_VT_MIN_INTERVAL": "0"})

    def test_missing_key_is_refused(self):
        with self.assertRaises(vt.VTError):
            vt.VTClient("")
        self.assertFalse(vt.key_from_env({}))

    def test_lookup_success_and_cache(self):
        payload = {"data": {"type": "domain", "id": "example.com", "attributes": {
            "last_analysis_stats": {"malicious": 0, "suspicious": 0,
                                    "harmless": 60, "undetected": 10}}}}
        self.client._get = lambda path: (200, payload, None)
        first = self.client.lookup("example.com")
        second = self.client.lookup("example.com")
        self.assertEqual(first["status"], "success")
        self.assertFalse(first["cached"])
        self.assertTrue(second["cached"])
        self.assertEqual(first["verdict"], "no_detection")

    def test_rate_limit_and_not_found_are_distinct(self):
        self.client._get = lambda path: (429, None, None)
        self.assertEqual(self.client.lookup("example.com")["status"], "rate_limited")
        self.client = vt.VTClient("k", env={"AEGIS_VT_MIN_INTERVAL": "0"})
        self.client._get = lambda path: (404, None, None)
        result = self.client.lookup("8.8.8.8")
        self.assertEqual(result["status"], "not_found")
        self.assertEqual(result["verdict"], "unknown")

    def test_no_secret_leak(self):
        self.assertNotIn("unit-test-key", repr(self.client))
        self.client._get = lambda path: (200, {"data": {"attributes": {}}}, None)
        result = self.client.lookup("example.com")
        self.assertNotIn("unit-test-key", str(result))


if __name__ == "__main__":
    unittest.main()
