"""Source-only structural checks for Dashboard V2 launcher authorization.

No PowerShell execution, launcher execution, provider call, or secret read.

Parser assumptions (deliberately small, no third-party dependency):
- Comments begin with ``#`` outside single/double quotes and run to end of line.
- Braces/parentheses in the launcher are structural, not quoted data.
- Backtick escapes and generated PowerShell are absent. If the launcher starts
  generating code, replace this parser with a real PowerShell parser rather
  than weakening these assertions.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

LAUNCHER = Path(__file__).resolve().parents[1] / "dashboard_v2" / "launch.ps1"
FLAG = "--allow-live-provider"

PY_CMD = re.compile(
    r"\b(?:python3|python|py)\s+-m\s+dashboard_v2(?:\s+([^\r\n]+))?",
    re.IGNORECASE,
)
SWITCH_DECL = re.compile(r"\[\s*switch\s*\]\s*\$AllowLiveProvider\b", re.IGNORECASE)
SWITCH_REF = re.compile(r"\$AllowLiveProvider\b", re.IGNORECASE)
IF_SWITCH = re.compile(r"\bif\s*\(\s*\$AllowLiveProvider\s*\)\s*\{", re.IGNORECASE)
ALT_FLAG = re.compile(r"allow[\s_\-]+live[\s_\-]+provider", re.IGNORECASE)
SWITCH_ASSIGN = re.compile(
    r"\$AllowLiveProvider\b\s*(?:=[^=]|\+\+|--|\+=|-=|\*=|/=)",
    re.IGNORECASE,
)
DERIVED_TOKENS = (
    "$env:", "$config", "$credpath", "$varspath", "get-content",
    "get-item", "test-path", "conf\\",
)
DYNAMIC_EXEC = re.compile(
    r"\bStart-Process\b|\bArgumentList\b|\bInvoke-Expression\b|\biex\b",
    re.IGNORECASE,
)

AI_NAMES = (
    "GEMINI_API_KEY",
    "AEGIS_LLM_CMD",
    "AEGIS_LLM_MODEL",
    "AEGIS_LLM_MODELS",
    "AEGIS_LLM_BASE",
    "AEGIS_LLM_KEY",
    "AEGIS_LLM_TIMEOUT",
)


def _strip_comments(source: str) -> str:
    cleaned = []
    for line in source.splitlines():
        out = []
        quote = None
        index = 0
        while index < len(line):
            char = line[index]
            if char == "#" and quote is None:
                break
            if quote is not None:
                if char == quote:
                    if index + 1 < len(line) and line[index + 1] == quote:
                        out.append(char)
                        index += 1
                    else:
                        quote = None
            elif char in ("'", '"'):
                quote = char
            out.append(char)
            index += 1
        cleaned.append("".join(out).rstrip())
    return "\n".join(cleaned)


def _matching(text: str, open_index: int, opener: str, closer: str) -> int:
    if open_index < 0 or open_index >= len(text) or text[open_index] != opener:
        raise ValueError(f"expected {opener!r} at index {open_index}")
    depth = 0
    quote = None
    index = open_index
    while index < len(text):
        char = text[index]
        if quote is not None:
            if char == quote:
                if index + 1 < len(text) and text[index + 1] == quote:
                    index += 1
                else:
                    quote = None
        elif char in ("'", '"'):
            quote = char
        elif char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return index
        index += 1
    raise ValueError(f"unbalanced {opener}{closer}")


def _parse_param(code: str) -> tuple[int, int, str]:
    match = re.search(r"\bparam\s*\(", code, re.IGNORECASE)
    if match is None:
        raise ValueError("param block not found")
    open_index = match.end() - 1
    close_index = _matching(code, open_index, "(", ")")
    return match.start(), close_index + 1, code[open_index + 1:close_index]


def _parse_auth(code: str) -> dict[str, int | str]:
    matches = list(IF_SWITCH.finditer(code))
    if len(matches) != 1:
        raise ValueError(f"expected exactly one switch guard, found {len(matches)}")
    match = matches[0]
    true_start = match.end()
    true_end = _matching(code, match.end() - 1, "{", "}")
    true_block = code[true_start:true_end]

    tail = code[true_end + 1:]
    else_match = re.match(r"\s*\belse\s*\{", tail, re.IGNORECASE)
    if else_match is None:
        raise ValueError("explicit else branch required")
    false_open = true_end + 1 + else_match.end() - 1
    false_end = _matching(code, false_open, "{", "}")
    false_block = code[false_open + 1:false_end]

    return {
        "if_start": match.start(),
        "true_start": true_start,
        "true_end": true_end,
        "true_block": true_block,
        "false_end": false_end,
        "false_block": false_block,
        "end": false_end + 1,
    }


class V2LaunchAuthorizationStaticTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = LAUNCHER.read_text(encoding="utf-8-sig")
        cls.code = _strip_comments(cls.source)
        cls.parse_error = None
        cls.param = None
        cls.auth = None
        try:
            cls.param = _parse_param(cls.code)
            cls.auth = _parse_auth(cls.code)
        except ValueError as exc:
            cls.parse_error = str(exc)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.source = ""
        cls.code = ""
        cls.param = None
        cls.auth = None

    def _parsed(self) -> tuple[tuple[int, int, str], dict[str, int | str]]:
        self.assertIsNone(self.parse_error, self.parse_error)
        self.assertIsNotNone(self.param)
        self.assertIsNotNone(self.auth)
        return self.param, self.auth

    @staticmethod
    def _tokens(block: str, label: str) -> list[str]:
        matches = list(PY_CMD.finditer(block))
        if len(matches) != 1:
            raise AssertionError(f"{label} branch must have one python command")
        arguments = (matches[0].group(1) or "").strip()
        return [token.lower() for token in arguments.split()]

    def test_launcher_exists_and_parses(self) -> None:
        self.assertTrue(LAUNCHER.is_file(), LAUNCHER)
        self._parsed()

    def test_param_declares_switch_as_first_statement(self) -> None:
        param, _ = self._parsed()
        start, _, body = param
        self.assertEqual(self.code[:start].strip(), "")
        self.assertRegex(body, SWITCH_DECL)

    def test_switch_is_declared_condition_only_and_never_assigned(self) -> None:
        param, auth = self._parsed()
        references = [match.start() for match in SWITCH_REF.finditer(self.code)]
        self.assertEqual(len(references), 2, references)
        self.assertEqual(
            sum(1 for pos in references if param[0] <= pos < param[1]), 1)
        self.assertEqual(
            sum(1 for pos in references
                if auth["if_start"] <= pos < auth["true_start"]), 1)
        self.assertNotRegex(self.code, SWITCH_ASSIGN)
        for line in self.code.splitlines():
            if SWITCH_REF.search(line):
                lowered = line.lower()
                for token in DERIVED_TOKENS:
                    self.assertNotIn(token, lowered, token)

    def test_authorization_block_has_one_decision_and_no_selection_inputs(self) -> None:
        _, auth = self._parsed()
        span = self.code[auth["if_start"]:auth["end"]]
        self.assertEqual(len(list(IF_SWITCH.finditer(span))), 1)
        self.assertEqual(len(re.findall(r"\bif\b", span, re.IGNORECASE)), 1)
        self.assertEqual(len(re.findall(r"\belse\b", span, re.IGNORECASE)), 1)
        self.assertNotRegex(
            span, re.compile(r"\belseif\b|\bswitch\b|\bcase\b", re.IGNORECASE))
        self.assertNotRegex(self.code, DYNAMIC_EXEC)
        for token in AI_NAMES + ("AEGIS_LLM_PROVIDER",):
            self.assertNotIn(token.lower(), span.lower(), token)

    def test_true_branch_passes_fixed_flag_only(self) -> None:
        _, auth = self._parsed()
        tokens = self._tokens(auth["true_block"], "true")
        self.assertEqual(tokens.count(FLAG.lower()), 1, tokens)
        self.assertFalse(any("$" in token for token in tokens), tokens)
        hits = [match.start() for match in re.finditer(re.escape(FLAG), self.code, re.IGNORECASE)]
        self.assertEqual(len(hits), 1, hits)
        self.assertTrue(auth["true_start"] <= hits[0] < auth["true_end"])

    def test_false_branch_and_all_other_paths_are_offline(self) -> None:
        _, auth = self._parsed()
        tokens = self._tokens(auth["false_block"], "false")
        self.assertFalse(any(FLAG.lower() in token for token in tokens), tokens)
        self.assertFalse(any("$" in token for token in tokens), tokens)
        for match in PY_CMD.finditer(self.code):
            self.assertTrue(
                auth["if_start"] <= match.start() < auth["end"],
                f"unguarded python command at {match.start()}",
            )

    def test_no_alternate_flag_token_outside_true_branch(self) -> None:
        _, auth = self._parsed()
        outside = [
            match.start() for match in ALT_FLAG.finditer(self.code)
            if not (auth["true_start"] <= match.start() < auth["true_end"])
        ]
        self.assertEqual(outside, [], outside)

    def test_legacy_ai_names_remain_allowlisted_only(self) -> None:
        _, auth = self._parsed()
        span = self.code[auth["if_start"]:auth["end"]].lower()
        for name in AI_NAMES:
            self.assertIn(name, self.source, name)
            self.assertNotIn(name.lower(), span, name)
        self.assertEqual(
            len(re.findall(r"\$aiNames\b", self.code, re.IGNORECASE)), 2)
