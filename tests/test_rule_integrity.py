#!/usr/bin/env python3
"""Static integrity checks for the whole Wazuh rule/decoder bundle.

This does NOT pretend to be wazuh-logtest.  It proves the things that can be
proved on this host: XML is parseable, ids are unique, levels/MITRE/references
are sane, and every hand-written test case points at a rule that exists.
Live firing still needs a manager and `wazuh-logtest`.
"""
from __future__ import annotations

import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
DECODERS_DIR = ROOT / "decoders"

# Stock Wazuh ids this bundle deliberately anchors on.  Kept explicit so a
# typo in if_sid cannot silently pass as "probably a built-in".
STOCK_IDS = {
    "406", "501", "510", "511", "512", "513", "514", "550", "553", "554",
    "5710", "5715", "5760", "5902", "60000", "60106", "60122", "60137", "86600",
    "92651", "92653",
    "23503", "23504", "23505", "23506", "31100", "31108", "4100", "52502",
}

MITRE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _xml(path: Path) -> ET.Element:
    """Rule/decoder files have several top-level elements by design."""
    data = path.read_text(encoding="utf-8-sig", errors="replace")
    data = re.sub(r"^\s*<\?xml[^>]*\?>", "", data)
    return ET.fromstring("<root>" + data + "</root>")


def _rule_files() -> list[Path]:
    return sorted(RULES_DIR.glob("*.xml"))


def _all_rules() -> list[ET.Element]:
    rules = []
    for path in _rule_files():
        rules.extend(_xml(path).findall(".//rule"))
    return rules


def _by_id() -> dict[str, ET.Element]:
    return {r.get("id"): r for r in _all_rules() if r.get("id")}


def _refs(rule: ET.Element) -> set[str]:
    out = set()
    for tag in ("if_sid", "if_matched_sid"):
        for node in rule.findall(tag):
            out |= {p.strip() for p in (node.text or "").split(",") if p.strip()}
    return out


class TestRuleIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = _all_rules()
        cls.by_id = _by_id()

    def test_bundle_size_and_new_files(self):
        self.assertGreaterEqual(len(self.rules), 308,
                                "rule bundle unexpectedly shrank")
        names = {p.name for p in _rule_files()}
        self.assertIn("101700-icmp-network.xml", names)
        self.assertIn("101800-remote-execution.xml", names)

    def test_every_xml_file_parses(self):
        for path in _rule_files() + sorted(DECODERS_DIR.glob("*.xml")):
            with self.subTest(file=path.name):
                _xml(path)  # raises on malformed XML

    def test_windows_auth_rules_use_winning_stock_anchors(self):
        """60000 loses to more specific stock children; keep the proven anchors."""
        expected = {"101800": ("if_matched_sid", "60122"),
                    "101801": ("if_sid", "92653"),
                    "101802": ("if_sid", "92651")}
        for rid, (tag, sid) in expected.items():
            rule = self.by_id[rid]
            self.assertEqual([node.text for node in rule.findall(tag)], [sid])

    def test_rule_ids_are_unique(self):
        seen: dict[str, str] = {}
        for path in _rule_files():
            for rule in _xml(path).findall(".//rule"):
                rid = rule.get("id")
                if not rid:
                    continue
                self.assertNotIn(rid, seen,
                                 f"duplicate rule {rid}: {seen.get(rid)} and {path.name}")
                seen[rid] = path.name

    def test_levels_and_descriptions(self):
        for rule in self.rules:
            with self.subTest(rule=rule.get("id")):
                level = rule.get("level")
                self.assertIsNotNone(level, "missing level")
                self.assertTrue(level.isdigit(), f"non-numeric level {level}")
                self.assertTrue(0 <= int(level) <= 15, f"level out of range: {level}")
                desc = rule.findtext("description") or ""
                self.assertTrue(desc.strip(), "missing description")

    def test_mitre_ids_are_well_formed(self):
        for rule in self.rules:
            mitre = rule.find("mitre")
            if mitre is None:
                continue
            for node in mitre.findall("id"):
                with self.subTest(rule=rule.get("id"), id=(node.text or "")):
                    self.assertRegex((node.text or "").strip(), MITRE_RE)

    def test_references_resolve(self):
        for rule in self.rules:
            for ref in _refs(rule):
                with self.subTest(rule=rule.get("id"), ref=ref):
                    self.assertTrue(
                        ref in self.by_id or ref in STOCK_IDS,
                        f"rule {rule.get('id')} references unknown rule {ref}")

    def test_frequency_rules_have_timeframe(self):
        for rule in self.rules:
            if int(rule.get("frequency") or 0) > 1:
                with self.subTest(rule=rule.get("id")):
                    self.assertGreater(int(rule.get("timeframe") or 0), 0,
                                       "frequency without timeframe never resets")
                    self.assertTrue(
                        rule.find("if_matched_sid") is not None
                        or rule.find("if_matched_group") is not None,
                        "frequency without if_matched_* is rejected by wazuh-analysisd")

    def test_group_attributes_have_no_empty_members(self):
        for path in _rule_files():
            for group in _xml(path).iter("group"):
                name = group.get("name") or ""
                if not name:
                    continue  # rule-level <group>child,</group> has no name attr
                with self.subTest(file=path.name, group=name):
                    self.assertNotIn(",,", name, "empty group member")

    def test_icmp_rule_matches_real_fixture_lines(self):
        """Offline stand-in for logtest: the regex must actually match the log."""
        lines = (ROOT / "tests" / "fixtures" / "detection" /
                 "icmp-flood.log").read_text(encoding="utf-8").splitlines()
        icmp_line = next(line for line in lines if "PROTO=ICMP" in line)
        tcp_line = next(line for line in lines if "PROTO=TCP" in line)
        rule = self.by_id["101700"]
        self.assertIn(rule.findtext("match"), icmp_line)
        self.assertRegex(icmp_line, rule.find("regex").text)
        self.assertNotRegex(tcp_line, rule.find("regex").text,
                            "ICMP rule must not swallow TCP drops")
        echo = self.by_id["101703"]
        self.assertRegex(icmp_line, echo.find("regex").text)
        allowed_line = next(line for line in lines if "NFT-ICMP" in line)
        allowed = self.by_id["101707"]
        self.assertIn(allowed.findtext("match"), allowed_line)
        self.assertNotIn(allowed.findtext("match"), icmp_line)

    def test_icmp_and_remote_execution_coverage(self):
        mitre = {
            tid.strip()
            for rule in self.rules
            for tid in ([node.text for node in rule.findall("mitre/id")])
            if tid
        }
        for technique in ("T1498", "T1021.001", "T1021.006", "T1047",
                          "T1059.005", "T1059.006"):
            with self.subTest(technique=technique):
                self.assertIn(technique, mitre)


class TestManualCaseIndex(unittest.TestCase):
    """Prove the hand-written case lists point at rules that actually exist."""

    def test_logtest_cases_expect_existing_rules(self):
        path = ROOT / "tests" / "logtest-cases.txt"
        ids = re.findall(r"^EXPECT\s+(\d+)\s*$", path.read_text(
            encoding="utf-8", errors="replace"), re.M)
        self.assertGreaterEqual(len(ids), 30, "logtest case list unexpectedly shrank")
        rules = _by_id()
        for rid in ids:
            with self.subTest(expect=rid):
                self.assertTrue(rid in rules or rid in STOCK_IDS,
                                f"case expects unknown rule {rid}")

    def test_verify_script_expects_existing_rules(self):
        path = ROOT / "scripts" / "99-verify.sh"
        if not path.exists():
            self.skipTest("deployment verification script is not part of the public edition")
        text = path.read_text(encoding="utf-8", errors="replace")
        ids = set()
        for block in re.findall(r"run_test\s+\"[^\"]*\"\s+(.*?)(?=\n\s*\n|\Z)",
                                text, re.S):
            found = re.findall(r'"(\d{3,6})"', block)
            if found:
                ids.add(found[-1])
        self.assertGreaterEqual(len(ids), 10, "smoke test list unexpectedly shrank")
        rules = _by_id()
        for rid in sorted(ids):
            with self.subTest(expect=rid):
                self.assertTrue(rid in rules or rid in STOCK_IDS,
                                f"smoke test expects unknown rule {rid}")


if __name__ == "__main__":
    unittest.main()
