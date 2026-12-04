#!/usr/bin/env python3
"""Offline tests for ``engines/ai_provider.py`` (P4.1).

No test opens a socket: HTTP cases patch ``http.client`` connection classes and
the CLI case runs a local child process that only sleeps. No live provider is
called and no shared OpenCode service is contacted.
"""
from __future__ import annotations

import base64
import json
import logging
import socket
import sys
import time
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest import mock
from urllib.error import URLError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engines"))

from ai_provider import (GEMINI_FALLBACK_MODEL, GEMINI_MODEL, GEMINI_MODELS, CliProvider,
                         FakeProvider, FallbackProvider, GeminiProvider, HttpProvider,
                         MAX_INPUT_BYTES, MAX_OUTPUT_TOKENS, OfflineProvider,
                         OpenCodeProvider, ProviderConfigError, ProviderResult,
                         SELECTOR_ENV, SUPPORTED_PROVIDERS, from_env, provider_from_descriptor, resolve_provider_descriptor,
                          selected_provider, verify_trusted_provider)


class _Resp:
    def __init__(self, status: int, body: bytes, headers: dict | None = None):
        self.status = status
        self._body = body
        self._pos = 0
        self._headers = headers or {}

    def getheader(self, name: str, default=None):
        return self._headers.get(name, default)

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            n = len(self._body) - self._pos
        chunk = self._body[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk


def _json_reply(text: str) -> bytes:
    return json.dumps({"choices": [{"message": {"content": text}}],
                       "usage": {"prompt_tokens": 1, "completion_tokens": 2,
                                 "total_tokens": 3, "note": "ignored"}}).encode()


def _opencode_reply(text: str) -> bytes:
    return json.dumps({"data": {"text": text}}).encode()


class _FakeOpenCodeAPI:
    """Loopback API test double: patches HTTP(S) connections, never opens one."""

    def __init__(self, *, response=None, request_exc=None, response_exc=None):
        self.created = []
        outer = self

        class Conn:
            def __init__(self, host, port=None, timeout=None, context=None):
                self.host, self.port, self.timeout, self.context = host, port, timeout, context
                self.closed = False
                outer.created.append(self)

            def request(self, method, path, body=None, headers=None):
                if request_exc:
                    raise request_exc
                self.request_args = (method, path, body, headers)

            def getresponse(self):
                if response_exc:
                    raise response_exc
                return response

            def close(self):
                self.closed = True

        self._patchers = (mock.patch("http.client.HTTPConnection", Conn),
                          mock.patch("http.client.HTTPSConnection", Conn))

    def __enter__(self):
        for patcher in self._patchers:
            patcher.start()
        return self

    def __exit__(self, *_exc):
        for patcher in reversed(self._patchers):
            patcher.stop()


class TestHttpProvider(unittest.TestCase):
    def _patch(self, *, response=None, request_exc=None, response_exc=None):
        created = []

        class Conn:
            def __init__(self, host, port=None, timeout=None, context=None):
                self.host = host
                self.port = port
                self.timeout = timeout
                self.context = context
                self.closed = False
                created.append(self)

            def request(self, method, path, body=None, headers=None):
                if request_exc:
                    raise request_exc
                self.request_args = (method, path, body, headers)

            def getresponse(self):
                if response_exc:
                    raise response_exc
                return response

            def close(self):
                self.closed = True

        patcher = mock.patch("http.client.HTTPSConnection", Conn)
        patcher.start()
        self.addCleanup(patcher.stop)
        return created

    def _provider(self, **kw):
        return HttpProvider(base="https://api.example.test/v1", key="test-key",
                            model="model-1", **kw)

    def test_result_shape(self):
        created = self._patch(response=_Resp(200, _json_reply('{"verdict":"tp"}')))
        result = self._provider().complete("sys", "user")
        self.assertIsInstance(result, ProviderResult)
        self.assertTrue(result.ok)
        self.assertEqual(result.text, '{"verdict":"tp"}')
        self.assertEqual((result.provider, result.model), ("http", "model-1"))
        self.assertGreaterEqual(result.latency_ms, 0)
        self.assertIsNone(result.error)
        self.assertEqual(result.http_status, 200)
        self.assertEqual(result.usage, {"prompt_tokens": 1, "completion_tokens": 2,
                                        "total_tokens": 3})

        method, path, body, headers = created[0].request_args
        self.assertEqual((method, path), ("POST", "/v1/chat/completions"))
        self.assertIn("Bearer test-key", headers["Authorization"])
        self.assertEqual(json.loads(body)["model"], "model-1")
        self.assertEqual(json.loads(body)["temperature"], 0)
        self.assertTrue(created[0].closed)

    def test_timeout(self):
        self._patch(request_exc=socket.timeout("slow"))
        result = self._provider().complete("sys", "user")
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "timeout")
        self.assertEqual(result.text, "")

    def test_unavailable(self):
        self._patch(response_exc=URLError("refused"))
        result = self._provider().complete("sys", "user")
        self.assertEqual(result.error, "unavailable")
        self.assertEqual(result.text, "")

    def test_http_error_status(self):
        for status in (429, 500):
            with self.subTest(status=status):
                self._patch(response=_Resp(status, b'{"error":"x"}'))
                result = self._provider().complete("sys", "user")
                self.assertEqual(result.error, "http_error")
                self.assertEqual(result.http_status, status)
                self.assertEqual(result.text, "")
                self.assertIsNone(result.retry_after_s)

    def test_retry_after_seconds_is_captured_on_http_error(self):
        self._patch(response=_Resp(429, b'{"error":"x"}',
                                   {"Retry-After": "38445"}))
        result = self._provider().complete("sys", "user")
        self.assertEqual((result.error, result.http_status), ("http_error", 429))
        self.assertEqual(result.retry_after_s, 38445.0)

    def test_retry_after_garbage_is_ignored(self):
        for raw in ("soon", "", "-5"):
            with self.subTest(retry_after=raw):
                self._patch(response=_Resp(429, b'{"error":"x"}',
                                           {"Retry-After": raw}))
                result = self._provider().complete("sys", "user")
                expected = 0.0 if raw == "-5" else None
                self.assertEqual(result.retry_after_s, expected)

    def test_oversize(self):
        self._patch(response=_Resp(200, b"x" * 110))
        result = self._provider(max_bytes=100).complete("sys", "user")
        self.assertEqual(result.error, "oversize")
        self.assertEqual(result.text, "")

    def test_empty(self):
        for body in (b"{}", b'{"choices":[]}', b'{"choices":[{"message":{}}]}',
                     b'{"choices":[{"message":{"content":""}}]}',
                     b"not json"):
            with self.subTest(body=body):
                self._patch(response=_Resp(200, body))
                result = self._provider().complete("sys", "user")
                self.assertEqual(result.error, "empty")
                self.assertEqual(result.text, "")

    def test_key_and_url_policy(self):
        sentinel = "sk-SENTINEL-abc123"
        provider = HttpProvider(base="https://api.example.test/v1", key=sentinel,
                               model="model-1")
        self.assertNotIn(sentinel, repr(provider))
        self.assertIn("redacted", repr(provider))

        for base in ("http://127.0.0.1:8080/v1", "http://localhost/v1",
                     "http://[::1]/v1", "http://api.example.test/v1", ""):
            with self.subTest(base=base):
                with self.assertRaises(ProviderConfigError):
                    HttpProvider(base=base, key=sentinel, model="model-1")

        self._patch(response=_Resp(302, b""))
        result = provider.complete("sys", "user")
        self.assertEqual(result.error, "http_error")
        self.assertEqual(result.http_status, 302)
        self.assertNotIn(sentinel, repr(result))


class TestGeminiProvider(unittest.TestCase):
    def _patch(self, *, response=None, request_exc=None, response_exc=None):
        created = []

        class Conn:
            def __init__(self, host, port=None, timeout=None, context=None):
                self.host, self.port, self.timeout, self.context = host, port, timeout, context
                self.closed = False
                created.append(self)

            def request(self, method, path, body=None, headers=None):
                if request_exc:
                    raise request_exc
                self.request_args = (method, path, body, headers)

            def getresponse(self):
                if response_exc:
                    raise response_exc
                return response

            def close(self):
                self.closed = True

        patcher = mock.patch("http.client.HTTPSConnection", Conn)
        patcher.start()
        self.addCleanup(patcher.stop)
        return created

    @staticmethod
    def _reply(text: str) -> bytes:
        return json.dumps({"outputs": [{"type": "model_output",
                                         "content": [{"type": "text", "text": text}]}]}).encode()

    def _provider(self):
        return GeminiProvider(key="gemini-test-key")

    def test_request_shape(self):
        created = self._patch(response=_Resp(200, self._reply("ok")))
        result = self._provider().complete("SYS", "USR")
        self.assertTrue(result.ok)
        self.assertEqual(result.text, "ok")
        self.assertEqual((result.provider, result.model), ("gemini", GEMINI_MODEL))
        self.assertEqual(result.http_status, 200)
        method, path, body, headers = created[0].request_args
        self.assertEqual((method, path), ("POST", "/v1beta/interactions"))
        self.assertEqual(created[0].host, "generativelanguage.googleapis.com")
        self.assertEqual(headers["x-goog-api-key"], "gemini-test-key")
        self.assertNotIn("Authorization", headers)
        payload = json.loads(body)
        self.assertEqual(payload["model"], GEMINI_MODEL)
        self.assertEqual(payload["input"], "USR")
        self.assertEqual(payload["system_instruction"], "SYS")
        self.assertEqual(payload["generation_config"],
                         {"max_output_tokens": MAX_OUTPUT_TOKENS,
                          "thinking_level": "low"})
        self.assertFalse(payload["store"])
        self.assertFalse(payload["stream"])
        self.assertTrue(created[0].closed)

    def test_response_model_is_reported_not_configured_alias(self):
        body = json.dumps({"model": "gemini-3.6-flash",
                           "steps": [{"type": "model_output",
                                      "content": [{"type": "text", "text": "ok"}]}]}).encode()
        self._patch(response=_Resp(200, body))
        result = self._provider().complete("s", "u")
        self.assertTrue(result.ok)
        self.assertEqual(result.model, "gemini-3.6-flash")

    def test_response_shapes(self):
        cases = (
            ({"output_text": "direct"}, "direct"),
            ({"outputs": [{"type": "model_output",
                           "content": [{"type": "text", "text": "from outputs"}]}]}, "from outputs"),
            ({"steps": [{"type": "model_output",
                         "content": [{"type": "text", "text": "from steps"}]}]}, "from steps"),
        )
        for payload, expected in cases:
            with self.subTest(payload=payload):
                self._patch(response=_Resp(200, json.dumps(payload).encode()))
                result = self._provider().complete("s", "u")
                self.assertTrue(result.ok)
                self.assertEqual(result.text, expected)

    def test_invalid_response_falls_back(self):
        bodies = (
            b"{}", b"not json", b'{"output_text":"  "}',
            b'{"outputs":[]}',
            b'{"outputs":[{"type":"user_input","content":[{"type":"text","text":"echo"}]}]}',
        )
        for body in bodies:
            with self.subTest(body=body):
                self._patch(response=_Resp(200, body))
                result = self._provider().complete("s", "u")
                self.assertFalse(result.ok)
                self.assertEqual(result.error, "empty")
                self.assertEqual(result.text, "")

    def test_transport_errors(self):
        self._patch(request_exc=socket.timeout("slow"))
        self.assertEqual(self._provider().complete("s", "u").error, "timeout")
        self._patch(response=_Resp(503, b'{"error":{"code":"service_unavailable"}}'))
        result = self._provider().complete("s", "u")
        self.assertEqual(result.error, "http_error")
        self.assertEqual(result.http_status, 503)
        self._patch(response=_Resp(200, b"x" * 120))
        self.assertEqual(GeminiProvider(key="k", max_bytes=100).complete("s", "u").error,
                         "oversize")

    @staticmethod
    def _g2_env(key: str, *, model: str = "gemini-3.8-flash") -> dict:
        return {SELECTOR_ENV: "gemini", "AEGIS_LLM_MODEL": model,
                "AEGIS_LLM_TIMEOUT": "60", "GEMINI_API_KEY": key}

    @staticmethod
    def _captured_logs(call) -> tuple:
        records = []

        class Capture(logging.Handler):
            def emit(self, record):
                records.append(self.format(record))

        handler = Capture()
        root = logging.getLogger()
        previous_level = root.level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        try:
            value = call()
        finally:
            root.removeHandler(handler)
            root.setLevel(previous_level)
        return value, "".join(records)

    def test_gemini_38_flash_request_shape_and_no_secret_leak(self):
        sentinel = "GEMINI-G2-REQUEST-SENTINEL"
        provider = from_env(self._g2_env(sentinel))
        self.assertEqual(provider._timeout_s, 60.0)
        self.assertEqual(provider.model, "gemini-3.8-flash")
        created = self._patch(response=_Resp(200, self._reply("ok")))
        result, logs = self._captured_logs(lambda: provider.complete("SYS", "USR"))

        self.assertTrue(result.ok)
        self.assertEqual((result.provider, result.model),
                         ("gemini", "gemini-3.8-flash"))
        method, path, body, headers = created[0].request_args
        self.assertEqual((method, path), ("POST", "/v1beta/interactions"))
        self.assertEqual(created[0].host, "generativelanguage.googleapis.com")
        self.assertEqual(headers["x-goog-api-key"], sentinel)
        self.assertNotIn("Authorization", headers)
        payload = json.loads(body)
        self.assertEqual(payload["model"], "gemini-3.8-flash")
        self.assertEqual(payload["system_instruction"], "SYS")
        self.assertEqual(payload["input"], "USR")
        self.assertEqual(payload["generation_config"]["max_output_tokens"],
                         MAX_OUTPUT_TOKENS)
        self.assertEqual(payload["generation_config"]["thinking_level"], "low")
        self.assertIn("store", payload)
        self.assertFalse(payload["store"])
        self.assertIn("stream", payload)
        self.assertFalse(payload["stream"])
        visible = "".join((repr(provider), repr(result), str(result.error or ""), logs))
        self.assertNotIn(sentinel, visible)
        self.assertTrue(created[0].closed)

    def test_gemini_38_flash_negative_configuration_fail_closed(self):
        sentinel = "GEMINI-G2-CONFIG-SENTINEL"
        base = self._g2_env(sentinel)
        cases = (
            dict(base, GEMINI_API_KEY=""),
            dict(base, GEMINI_API_KEY=" \t "),
            dict(base, AEGIS_LLM_MODEL=""),
            dict(base, AEGIS_LLM_MODEL=" \t "),
            dict(base, **{SELECTOR_ENV: "gemini-x"}),
        )
        for env in cases:
            with self.subTest(selector=env.get(SELECTOR_ENV),
                              key=bool((env.get("GEMINI_API_KEY") or "").strip()),
                              model=bool((env.get("AEGIS_LLM_MODEL") or "").strip())):
                with self.assertRaises(ProviderConfigError) as ctx:
                    from_env(env)
                self.assertNotIn(sentinel, str(ctx.exception))

    def test_gemini_38_flash_transport_failures_are_classified_and_redacted(self):
        sentinel = "GEMINI-G2-TRANSPORT-SENTINEL"
        provider = from_env(self._g2_env(sentinel))
        cases = (
            ("http_error", _Resp(503, ('{"detail":"' + sentinel + '"}').encode()),
             None, 503),
            ("empty", _Resp(200, ("not json " + sentinel).encode()), None, 200),
            ("timeout", None, socket.timeout(sentinel), None),
            ("oversize", _Resp(200, b"x" * 70000 + sentinel.encode()), None, 200),
        )
        for expected, response, request_exc, status in cases:
            with self.subTest(expected=expected):
                self._patch(response=response, request_exc=request_exc)
                result, logs = self._captured_logs(lambda: provider.complete("s", "u"))
                self.assertEqual(result.error, expected)
                self.assertEqual(result.http_status, status)
                visible = "".join((repr(provider), repr(result),
                                   str(result.error or ""), logs))
                self.assertNotIn(sentinel, visible)

    def test_key_policy_and_bounded_input(self):
        sentinel = "gemini-SENTINEL-key"
        provider = GeminiProvider(key=sentinel)
        self.assertNotIn(sentinel, repr(provider))
        self.assertIn("redacted", repr(provider))
        with self.assertRaises(ProviderConfigError):
            GeminiProvider(key="   ")

        # Over-limit input is rejected before any connection; it is never
        # truncated to fit.
        created = self._patch(response=_Resp(200, self._reply("ok")))
        result = provider.complete("s", "x" * (MAX_INPUT_BYTES + 1))
        self.assertEqual(result.error, "input_too_large")
        self.assertEqual(created, [])

    def test_prompt_byte_limit_is_utf8_and_body_is_verbatim(self):
        # Arabic letters are 2 UTF-8 bytes each: exactly 20000 bytes here,
        # which is over the limit in character terms but exactly on the byte
        # ceiling, so it must be accepted and carried verbatim.
        exact = "\u0627" * (MAX_INPUT_BYTES // 2)
        self.assertEqual(len(exact.encode("utf-8")), MAX_INPUT_BYTES)
        created = self._patch(response=_Resp(200, self._reply("ok")))
        result = GeminiProvider(key="k").complete("s", exact)
        self.assertIsNone(result.error)
        self.assertEqual(len(created), 1)
        body = json.loads(created[0].request_args[2])
        self.assertEqual(body["input"], exact)
        self.assertEqual(body["input"].encode("utf-8"), exact.encode("utf-8"))

        # One more multibyte character crosses the byte ceiling: zero new
        # requests and no partial/mangled prompt.
        created = self._patch(response=_Resp(200, self._reply("ok")))
        result = GeminiProvider(key="k").complete("s", exact + "\u0627")
        self.assertEqual(result.error, "input_too_large")
        self.assertEqual(created, [])

    def test_gemini_model_allowlist_accepts_exact_models(self):
        sentinel = "GEMINI-G4-ALLOW-SENTINEL"
        self.assertEqual(GEMINI_MODELS, ("gemini-3.5-flash", "gemini-3.8-flash",
                                         "gemini-3-flash-preview", "gemini-3.5-flash-lite"))
        for model in GEMINI_MODELS:
            with self.subTest(model=model):
                provider = from_env(self._g2_env(sentinel, model=model))
                self.assertEqual(provider.model, model)
                created = self._patch(response=_Resp(200, self._reply("ok")))
                result, logs = self._captured_logs(
                    lambda: provider.complete("SYS", "USR"))
                self.assertEqual(len(created), 1)
                payload = json.loads(created[0].request_args[2])
                self.assertEqual(payload["model"], model)
                self.assertEqual(result.model, model)
                visible = "".join((repr(provider), repr(result), logs))
                self.assertNotIn(sentinel, visible)

    def test_gemini_model_allowlist_rejects_unlisted_models_without_network_or_call(self):
        key_sentinel = "GEMINI-G4-REJECT-KEY-SENTINEL"
        rejected = (
            "", " \t ", " gemini-3.8-flash", "gemini-3.5-flash ",
            "gemini-flash-lite-latest", "gemini-3.8-flas",
            "gemini-3.9-flash", "gemini-4.0-flash", "unknown-model",
        )
        for index, model in enumerate(rejected):
            with self.subTest(case=index):
                env = self._g2_env(key_sentinel, model=model)
                created = self._patch(response=_Resp(200, self._reply("ok")))

                def attempt():
                    with self.assertRaises(ProviderConfigError) as ctx:
                        from_env(env)
                    return ctx.exception

                with mock.patch.object(
                        GeminiProvider, "complete",
                        side_effect=AssertionError("invalid model must not call provider")) as complete:
                    exc, logs = self._captured_logs(attempt)
                self.assertIsInstance(exc, ProviderConfigError)
                self.assertEqual(created, [])
                complete.assert_not_called()
                visible = "".join((str(exc), repr(exc), logs,
                                   json.dumps({"error": str(exc)})))
                self.assertNotIn(key_sentinel, visible)
                if model.strip():
                    self.assertNotIn(model, visible)

    def test_gemini_model_allowlist_enforced_on_direct_construction(self):
        key_sentinel = "GEMINI-G4-DIRECT-SENTINEL"
        for model in GEMINI_MODELS:
            provider = GeminiProvider(key=key_sentinel, model=model)
            self.assertEqual(provider.model, model)
            self.assertNotIn(key_sentinel, repr(provider))

        rejected = ("", " \t ", " gemini-3.8-flash", "gemini-3.5-flash ",
                    "gemini-flash-lite-latest", "gemini-3.8-flas",
                    "gemini-4.0-flash")
        for index, model in enumerate(rejected):
            with self.subTest(case=index):
                created = self._patch(response=_Resp(200, self._reply("ok")))
                with mock.patch.object(
                        GeminiProvider, "complete",
                        side_effect=AssertionError("invalid model must not call provider")) as complete:
                    with self.assertRaises(ProviderConfigError) as ctx:
                        GeminiProvider(key=key_sentinel, model=model)
                self.assertEqual(created, [])
                complete.assert_not_called()
                self.assertNotIn(key_sentinel, str(ctx.exception))
                if model.strip():
                    self.assertNotIn(model, str(ctx.exception))


class TestTrustedDescriptor(unittest.TestCase):
    def test_descriptor_is_immutable_and_provider_identity_is_exact(self):
        env = {SELECTOR_ENV: "gemini", "AEGIS_LLM_MODEL": GEMINI_MODEL,
               "GEMINI_API_KEY": "synthetic-key"}
        descriptor = resolve_provider_descriptor(live_allowed=True, env=env)
        with self.assertRaises(FrozenInstanceError):
            descriptor.model = "gemini-flash-lite-latest"
        provider = provider_from_descriptor(descriptor)
        self.assertIsInstance(provider, GeminiProvider)
        self.assertTrue(verify_trusted_provider(provider, descriptor))

        class Lookalike:
            provider, model = "gemini", GEMINI_MODEL

        for candidate in (Lookalike(), FallbackProvider(provider, OfflineProvider()),
                          type("Wrapper", (), {"provider": "gemini", "model": GEMINI_MODEL})()):
            with self.subTest(candidate=type(candidate).__name__):
                self.assertFalse(verify_trusted_provider(candidate, descriptor))

        offline = resolve_provider_descriptor(live_allowed=False, env={})
        self.assertIsInstance(provider_from_descriptor(offline), OfflineProvider)
        self.assertFalse(verify_trusted_provider(provider, offline))


class TestOpenCodeProvider(unittest.TestCase):
    PASSWORD = "oc-test-password-SENTINEL"

    def _provider(self, **kw):
        return OpenCodeProvider(base="http://127.0.0.1:28894",
                                model="opencode/big-pickle", password=self.PASSWORD, **kw)

    def test_success_request_shape_and_secret_redaction(self):
        reply = '{"verdict":"tp"}'
        with _FakeOpenCodeAPI(response=_Resp(200, _opencode_reply(reply))) as api:
            provider = self._provider()
            result = provider.complete("SYS", "USR")

        self.assertTrue(result.ok)
        self.assertEqual(result.text, reply)
        self.assertEqual((result.provider, result.model),
                         ("opencode", "opencode/big-pickle"))
        self.assertEqual(result.http_status, 200)
        self.assertGreaterEqual(result.latency_ms, 0)
        method, path, body, headers = api.created[0].request_args
        self.assertEqual((method, path), ("POST", "/api/experimental/generate/text"))
        self.assertEqual(json.loads(body), {
            "prompt": "SYS\n\nUSR\n",
            "model": {"providerID": "opencode", "id": "big-pickle"},
        })
        expected = ("Basic " + base64.b64encode(
            f"opencode:{self.PASSWORD}".encode()).decode("ascii"))
        self.assertEqual(headers["Authorization"], expected)
        self.assertNotIn(self.PASSWORD, headers["Authorization"])
        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertTrue(api.created[0].closed)
        self.assertNotIn(self.PASSWORD, repr(provider))
        self.assertNotIn(self.PASSWORD, repr(result))
        self.assertIn("redacted", repr(provider))

    def test_missing_password_is_rejected(self):
        with self.assertRaises(ProviderConfigError):
            OpenCodeProvider(base="http://127.0.0.1:28894",
                             model="opencode/big-pickle")

    def test_legacy_bearer_token_is_not_accepted(self):
        env = {"AEGIS_LLM_PROVIDER": "opencode",
               "AEGIS_LLM_OPENCODE_BASE": "http://127.0.0.1:28894",
               "AEGIS_LLM_MODEL": "opencode/big-pickle",
               "AEGIS_LLM_OPENCODE_TOKEN": self.PASSWORD}
        with self.assertRaisesRegex(ProviderConfigError,
                                    "AEGIS_LLM_OPENCODE_PASSWORD is required"):
            from_env(env)

    def test_invalid_credentials_do_not_leak_secret(self):
        with _FakeOpenCodeAPI(response=_Resp(401, b'{}')) as api:
            result = self._provider().complete("s", "u")
        self.assertEqual((result.error, result.http_status), ("http_error", 401))
        self.assertNotIn(self.PASSWORD, repr(result))
        method, path, body, headers = api.created[0].request_args
        self.assertNotIn(self.PASSWORD, headers["Authorization"])

    def test_model_ref_accepts_free_id_and_variant(self):
        provider = OpenCodeProvider(base="http://localhost:4096",
                                    model="big-pickle#fast", password=self.PASSWORD)
        self.assertEqual(provider._model_ref,
                         {"providerID": "opencode", "id": "big-pickle",
                          "variant": "fast"})
        with self.assertRaises(ProviderConfigError):
            OpenCodeProvider(base="http://localhost:4096", model="",
                             password=self.PASSWORD)

    def test_loopback_only_endpoint_validation(self):
        for base in ("http://127.0.0.1:28894", "http://localhost:4096",
                     "http://[::1]:4096", "https://localhost:4096"):
            with self.subTest(base=base):
                provider = OpenCodeProvider(base=base, model="opencode/big-pickle",
                                            password=self.PASSWORD)
                self.assertIn(provider._host, {"127.0.0.1", "localhost", "::1"})
        for base in ("http://192.0.2.3:8100", "https://opencode.example.test",
                     "ftp://localhost", "http://user:pw@localhost", ""):
            with self.subTest(base=base):
                with self.assertRaises(ProviderConfigError):
                    OpenCodeProvider(base=base, model="opencode/big-pickle",
                                     password=self.PASSWORD)

    def test_error_classification(self):
        with _FakeOpenCodeAPI(request_exc=socket.timeout("slow")):
            result = self._provider().complete("s", "u")
        self.assertEqual(result.error, "timeout")
        self.assertEqual(result.text, "")

        with _FakeOpenCodeAPI(response_exc=URLError("refused")):
            self.assertEqual(self._provider().complete("s", "u").error, "unavailable")

        with _FakeOpenCodeAPI(response=_Resp(503, b'{}')):
            result = self._provider().complete("s", "u")
        self.assertEqual((result.error, result.http_status), ("http_error", 503))

        with _FakeOpenCodeAPI(response=_Resp(200, b"x" * 110)):
            result = self._provider(max_bytes=100).complete("s", "u")
        self.assertEqual(result.error, "oversize")

        for body in (b"{}", b"not json", b'{"data":{}}',
                     b'{"data":{"text":"  "}}'):
            with self.subTest(body=body):
                with _FakeOpenCodeAPI(response=_Resp(200, body)):
                    result = self._provider().complete("s", "u")
                self.assertEqual(result.error, "empty")
                self.assertEqual(result.text, "")


class TestFallbackProvider(unittest.TestCase):
    @staticmethod
    def _ok(model=GEMINI_MODEL):
        return ProviderResult("answer", "gemini", model, 1)

    @staticmethod
    def _err(error, status=None):
        return ProviderResult("", "gemini", GEMINI_MODEL, 1,
                              error=error, http_status=status)

    def test_no_fallback_on_success_or_permanent_error(self):
        for primary in (self._ok(), self._err("http_error", 400), self._err("empty")):
            with self.subTest(primary=primary):
                first, second = FakeProvider([primary]), FakeProvider([self._ok()])
                result = FallbackProvider(first, second).complete("s", "u")
                self.assertEqual(result, primary)
                self.assertEqual(len(first.calls), 1)
                self.assertEqual(len(second.calls), 0)

    def test_single_fallback_on_transient(self):
        for primary in (self._err("timeout"), self._err("http_error", 429),
                        self._err("http_error", 503)):
            with self.subTest(primary=primary):
                first = FakeProvider([primary])
                second = FakeProvider([self._ok(GEMINI_FALLBACK_MODEL)])
                result = FallbackProvider(first, second).complete("s", "u")
                self.assertTrue(result.ok)
                self.assertEqual(result.text, "answer")
                self.assertEqual(result.model, GEMINI_FALLBACK_MODEL)
                self.assertEqual(len(first.calls), 1)
                self.assertEqual(len(second.calls), 1)

    def test_no_third_attempt_on_double_failure(self):
        first = FakeProvider([self._err("http_error", 503)])
        second = FakeProvider([self._err("http_error", 503)])
        result = FallbackProvider(first, second).complete("s", "u")
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "http_error")
        self.assertEqual(len(second.calls), 1)

    def test_primary_cooldown_skips_attempt_but_keeps_fallback(self):
        first = FakeProvider([self._err("http_error", 429), self._ok()])
        second = FakeProvider([self._ok(GEMINI_FALLBACK_MODEL)])
        provider = FallbackProvider(first, second, cooldown_s=60)
        self.assertEqual(provider.complete("s", "u").model, GEMINI_FALLBACK_MODEL)
        self.assertEqual(provider.complete("s", "u").model, GEMINI_FALLBACK_MODEL)
        self.assertEqual(len(first.calls), 1)
        self.assertEqual(len(second.calls), 2)

    def test_quota_exhaustion_cools_both_models(self):
        err = self._err("http_error", 429)
        first = FakeProvider([err, self._ok()])
        second = FakeProvider([err, self._ok()])
        provider = FallbackProvider(first, second, cooldown_s=60)
        first_result = provider.complete("s", "u")
        self.assertEqual((first_result.error, first_result.http_status),
                         ("http_error", 429))
        second_result = provider.complete("s", "u")
        self.assertEqual(second_result.error, "cooldown")
        self.assertEqual((len(first.calls), len(second.calls)), (1, 1))

    def test_permanent_error_is_not_cooled(self):
        first = FakeProvider([self._err("http_error", 400), self._ok()])
        provider = FallbackProvider(first, FakeProvider([self._ok()]), cooldown_s=60)
        self.assertEqual(provider.complete("s", "u").error, "http_error")
        self.assertTrue(provider.complete("s", "u").ok)
        self.assertEqual(len(first.calls), 2)


class TestExplicitSelection(unittest.TestCase):
    """Selector-only provider construction; network and child processes are blocked."""

    def setUp(self):
        blockers = (
            mock.patch("http.client.HTTPSConnection",
                       side_effect=AssertionError("network blocked")),
            mock.patch("http.client.HTTPConnection",
                       side_effect=AssertionError("network blocked")),
            mock.patch("subprocess.run",
                       side_effect=AssertionError("child process blocked")),
        )
        for blocker in blockers:
            blocker.start()
            self.addCleanup(blocker.stop)

    @staticmethod
    def _env(selection, **overrides):
        env = {SELECTOR_ENV: selection, "AEGIS_LLM_MODEL": "m1"}
        env.update(overrides)
        return env

    @staticmethod
    def _valid(selection):
        return {
            "offline": {},
            "gemini": {"GEMINI_API_KEY": "gemini-test-key",
                       "AEGIS_LLM_MODEL": GEMINI_MODEL},
            "opencode": {"AEGIS_LLM_OPENCODE_BASE": "http://127.0.0.1:28894",
                         "AEGIS_LLM_OPENCODE_PASSWORD": "oc-test-password"},
            "cli": {"AEGIS_LLM_CMD": "local-test --model {model}"},
            "openai_compatible": {"AEGIS_LLM_BASE": "https://api.example.test/v1",
                                  "AEGIS_LLM_KEY": "http-test-key"},
        }[selection]

    def test_missing_selector_is_offline(self):
        self.assertEqual(selected_provider({}), "offline")
        provider = from_env({})
        self.assertIsInstance(provider, OfflineProvider)
        result = provider.complete("s", "u")
        self.assertFalse(result.ok)
        self.assertEqual(result.provider, "offline")

    def test_unknown_selector_fails_closed(self):
        with self.assertRaises(ProviderConfigError) as ctx:
            from_env({SELECTOR_ENV: "gemini-x", "GEMINI_API_KEY": "k",
                      "AEGIS_LLM_MODEL": "m"})
        self.assertIn(SELECTOR_ENV, str(ctx.exception))
        self.assertNotIn("gemini-x", str(ctx.exception))
        self.assertEqual(selected_provider({SELECTOR_ENV: " GEMINI "}), "gemini")

    def test_each_supported_provider_is_selected(self):
        expected = {
            "offline": OfflineProvider, "gemini": GeminiProvider,
            "opencode": OpenCodeProvider, "cli": CliProvider,
            "openai_compatible": HttpProvider,
        }
        self.assertEqual(set(SUPPORTED_PROVIDERS), set(expected))
        for selection, cls in expected.items():
            with self.subTest(selection=selection):
                env = self._env(selection, **self._valid(selection))
                provider = from_env(env)
                self.assertIsInstance(provider, cls)
                self.assertNotIsInstance(provider, FallbackProvider)
                if selection != "offline":
                    expected_model = GEMINI_MODEL if selection == "gemini" else "m1"
                    self.assertEqual(provider.model, expected_model)

    def test_gemini_wins_only_when_explicitly_selected(self):
        env = self._env("gemini", GEMINI_API_KEY="gemini-test-key",
                        AEGIS_LLM_MODEL=GEMINI_MODEL,
                        AEGIS_LLM_OPENCODE_BASE="http://127.0.0.1:28894",
                        AEGIS_LLM_OPENCODE_PASSWORD="oc-test-password",
                        AEGIS_LLM_BASE="https://api.example.test/v1",
                        AEGIS_LLM_KEY="http-test-key")
        provider = from_env(env)
        self.assertIsInstance(provider, GeminiProvider)
        self.assertNotIsInstance(provider, FallbackProvider)

    def test_opencode_wins_only_when_explicitly_selected(self):
        env = self._env("opencode", GEMINI_API_KEY="gemini-test-key",
                        AEGIS_LLM_OPENCODE_BASE="http://127.0.0.1:28894",
                        AEGIS_LLM_OPENCODE_PASSWORD="oc-test-password",
                        AEGIS_LLM_BASE="https://api.example.test/v1",
                        AEGIS_LLM_KEY="http-test-key")
        self.assertIsInstance(from_env(env), OpenCodeProvider)

    def test_cli_wins_only_when_explicitly_selected(self):
        env = self._env("cli", GEMINI_API_KEY="gemini-test-key",
                        AEGIS_LLM_CMD="local-test --model {model}")
        self.assertIsInstance(from_env(env), CliProvider)

    def test_http_wins_only_when_explicitly_selected(self):
        env = self._env("openai_compatible", GEMINI_API_KEY="gemini-test-key",
                        AEGIS_LLM_OPENCODE_BASE="http://127.0.0.1:28894",
                        AEGIS_LLM_OPENCODE_PASSWORD="oc-test-password",
                        AEGIS_LLM_BASE="https://api.example.test/v1",
                        AEGIS_LLM_KEY="http-test-key")
        self.assertIsInstance(from_env(env), HttpProvider)

    def test_deepseek_marker_does_not_override_selector(self):
        marker_env = {"AEGIS_LLM_BASE": "https://deepseek.example.test/v1",
                      "AEGIS_LLM_KEY": "http-test-key", "AEGIS_LLM_MODEL": "m1"}
        gemini = from_env({**marker_env, SELECTOR_ENV: "gemini",
                           "AEGIS_LLM_MODEL": GEMINI_MODEL,
                           "GEMINI_API_KEY": "gemini-test-key"})
        self.assertIsInstance(gemini, GeminiProvider)
        http = from_env({**marker_env, SELECTOR_ENV: "openai_compatible"})
        self.assertIsInstance(http, HttpProvider)
        self.assertEqual(http.model, "m1")

    def test_missing_required_variable_fails_closed(self):
        cases = (
            ("gemini", "GEMINI_API_KEY"),
            ("opencode", "AEGIS_LLM_OPENCODE_BASE"),
            ("opencode", "AEGIS_LLM_OPENCODE_PASSWORD"),
            ("cli", "AEGIS_LLM_CMD"),
            ("openai_compatible", "AEGIS_LLM_BASE"),
            ("openai_compatible", "AEGIS_LLM_KEY"),
        )
        for selection, name in cases:
            with self.subTest(selection=selection, name=name):
                env = self._env(selection, **self._valid(selection))
                env.pop(name)
                with self.assertRaises(ProviderConfigError) as ctx:
                    from_env(env)
                self.assertIn(name, str(ctx.exception))

    def test_blank_required_values_are_rejected(self):
        cases = (
            ("gemini", "GEMINI_API_KEY"), ("gemini", "AEGIS_LLM_MODEL"),
            ("opencode", "AEGIS_LLM_OPENCODE_BASE"),
            ("opencode", "AEGIS_LLM_OPENCODE_PASSWORD"),
            ("cli", "AEGIS_LLM_CMD"),
            ("openai_compatible", "AEGIS_LLM_BASE"),
            ("openai_compatible", "AEGIS_LLM_KEY"),
        )
        for selection, name in cases:
            with self.subTest(selection=selection, name=name):
                env = self._env(selection, **self._valid(selection))
                env[name] = " \t\r\n "
                with self.assertRaises(ProviderConfigError) as ctx:
                    from_env(env)
                self.assertIn(name, str(ctx.exception))

    def test_unrelated_provider_variables_cannot_substitute(self):
        env = self._env("gemini", AEGIS_LLM_BASE="https://api.example.test/v1",
                        AEGIS_LLM_KEY="http-test-key")
        with self.assertRaises(ProviderConfigError) as ctx:
            from_env(env)
        self.assertIn("GEMINI_API_KEY", str(ctx.exception))

    def test_secret_values_absent_from_repr_and_errors(self):
        cases = (
            self._env("gemini", GEMINI_API_KEY="gemini-SENTINEL",
                      AEGIS_LLM_MODEL=GEMINI_MODEL),
            self._env("opencode", AEGIS_LLM_OPENCODE_BASE="http://127.0.0.1:28894",
                      AEGIS_LLM_OPENCODE_PASSWORD="oc-SENTINEL"),
            self._env("openai_compatible", AEGIS_LLM_BASE="https://api.example.test/v1",
                      AEGIS_LLM_KEY="http-SENTINEL"),
        )
        for env in cases:
            with self.subTest(selection=env[SELECTOR_ENV]):
                provider = from_env(env)
                text = repr(provider)
                for value in ("gemini-SENTINEL", "oc-SENTINEL", "http-SENTINEL"):
                    self.assertNotIn(value, text)
        with self.assertRaises(ProviderConfigError) as ctx:
            from_env({SELECTOR_ENV: "gemini", "AEGIS_LLM_MODEL": "m1"})
        self.assertNotIn("gemini-test-key", str(ctx.exception))

    def test_timeout_is_optional_and_clamped(self):
        env = self._env("cli", AEGIS_LLM_CMD="local-test --model {model}",
                        AEGIS_LLM_TIMEOUT="999")
        self.assertEqual(from_env(env)._timeout_s, 120.0)
        env["AEGIS_LLM_TIMEOUT"] = "1"
        self.assertEqual(from_env(env)._timeout_s, 5.0)


class TestCliProvider(unittest.TestCase):
    def test_cli_timeout(self):
        provider = CliProvider(
            cmd=[sys.executable, "-c", "import time; time.sleep(5)"], model="m")
        started = time.monotonic()
        result = provider.complete("sys", "user", timeout_s=0.5)
        elapsed = time.monotonic() - started
        self.assertEqual(result.error, "timeout")
        self.assertEqual(result.text, "")
        self.assertLess(elapsed, 4.0)


if __name__ == "__main__":
    unittest.main()
