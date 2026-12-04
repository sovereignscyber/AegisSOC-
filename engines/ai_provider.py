#!/usr/bin/env python3
"""AI provider clients for the incident analyzer.

Provider selection is explicit via ``AEGIS_LLM_PROVIDER``; absent means
``offline``. No provider is inferred from unrelated environment variables and
no cross-provider fallback is performed. ``HttpProvider`` requires HTTPS,
verifies the certificate, never follows a redirect, and never reads proxy
environment variables. ``OpenCodeProvider`` requires an explicit loopback-only
base and never discovers, starts, or restarts the shared service.

Policy that this module enforces:

* a wall-clock deadline checked before connecting and before each read chunk;
* a hard response cap (64 KiB) discarded when exceeded;
* transport problems are returned as classified errors, never raised;
* credentials are held in memory only, never logged, never part of a result;
  OpenCode uses Basic auth to http(s) loopback URLs.

Usage::

    from ai_provider import from_env
    result = from_env().complete(system, user)
    if result.ok:
        print(result.text)
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import shlex
import socket
import ssl
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Iterable, Protocol, Sequence
from urllib.parse import urlsplit

MAX_RESPONSE_BYTES = 65536
DEFAULT_TIMEOUT_S = 30.0
MIN_TIMEOUT_S, MAX_TIMEOUT_S = 5.0, 120.0
ERROR_CLASSES = ("timeout", "unavailable", "http_error", "oversize", "empty", "cooldown")
_READ_CHUNK = 8192
# shortcut: 3.8-flash rejects thinking_level=minimal and 503s under load; the
# 3.5 alias is the default for direct GeminiProvider construction. The legacy
# flash-lite constant remains only for explicit FallbackProvider callers.
GEMINI_MODEL = "gemini-3.5-flash"
# Exact IDs only: no trim, alias, or fallback on the Gemini L1 path.
GEMINI_MODELS = (GEMINI_MODEL, "gemini-3.8-flash", "gemini-3-flash-preview",
                 "gemini-3.5-flash-lite")
GEMINI_FALLBACK_MODEL = "gemini-flash-lite-latest"
GEMINI_HOST = "generativelanguage.googleapis.com"
GEMINI_PATH = "/v1beta/interactions"
# One authoritative prompt/user ceiling, measured in UTF-8 bytes (not Python
# characters). Every caller that can reach a provider uses this value.
MAX_INPUT_BYTES = 20000
MAX_OUTPUT_TOKENS = 4000
COOLDOWN_S = 300.0
OPENCODE_PATH = "/api/experimental/generate/text"
OPENCODE_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
# shortcut: observed v2.3.0 service uses Basic auth; no local Bearer support found.
OPENCODE_AUTH_USERNAME = "opencode"
SELECTOR_ENV = "AEGIS_LLM_PROVIDER"
PROVIDER_OFFLINE = "offline"
PROVIDER_GEMINI = "gemini"
PROVIDER_OPENCODE = "opencode"
PROVIDER_CLI = "cli"
PROVIDER_OPENAI_COMPATIBLE = "openai_compatible"
SUPPORTED_PROVIDERS = (
    PROVIDER_OFFLINE, PROVIDER_GEMINI, PROVIDER_OPENCODE,
    PROVIDER_CLI, PROVIDER_OPENAI_COMPATIBLE,
)


class ProviderConfigError(ValueError):
    """The configured transport cannot be used safely."""


@dataclass(frozen=True)
class ProviderDescriptor:
    """One immutable, authorization-bound provider selection.

    ``api_key`` is held in memory only and never rendered by ``repr``.
    """

    provider: str
    model: str
    timeout_s: float
    live_allowed: bool
    api_key: str = field(default="", repr=False, compare=False)


def _validate_gemini_model(model) -> None:
    if not isinstance(model, str) or model not in GEMINI_MODELS:
        raise ProviderConfigError(
            "AEGIS_LLM_MODEL is not in the approved Gemini L1 allowlist")


@dataclass(frozen=True)
class ProviderResult:
    text: str
    provider: str
    model: str
    latency_ms: int
    error: str | None = None
    http_status: int | None = None
    usage: dict | None = None
    retry_after_s: float | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and bool(self.text)


class Provider(Protocol):
    provider: str
    model: str

    def complete(self, system: str, user: str, *,
                 timeout_s: float | None = None) -> ProviderResult: ...


class OfflineProvider:
    """Explicit offline selection: no network, no child process, no inference."""

    provider = PROVIDER_OFFLINE
    model = "none"

    def complete(self, system: str, user: str, *,
                 timeout_s: float | None = None) -> ProviderResult:
        return ProviderResult("", self.provider, self.model, 0,
                              error="offline: no live provider selected")


def _elapsed_ms(started: float) -> int:
    return max(0, int((time.monotonic() - started) * 1000))


def _retry_after_s(value) -> float | None:
    """Only a numeric Retry-After is honored; capped at one day."""
    try:
        seconds = float((value or "").strip())
    except (AttributeError, TypeError, ValueError):
        return None
    return min(max(0.0, seconds), 86400.0)


def _numeric_usage(obj) -> dict | None:
    if not isinstance(obj, dict):
        return None
    usage = {k: v for k, v in obj.items()
             if isinstance(v, (int, float)) and not isinstance(v, bool)}
    return usage or None


class HttpProvider:
    """OpenAI-compatible HTTPS client. One attempt, verified TLS, no proxy."""

    provider = "http"

    def __init__(self, *, base: str, key: str, model: str,
                 max_bytes: int = MAX_RESPONSE_BYTES,
                 timeout_s: float = DEFAULT_TIMEOUT_S):
        parsed = urlsplit((base or "").strip())
        if parsed.scheme != "https":
            raise ProviderConfigError(
                "AEGIS_LLM_BASE must be https://; plain http is refused for every host")
        if not parsed.hostname:
            raise ProviderConfigError("AEGIS_LLM_BASE has no host")
        if parsed.username or parsed.password:
            raise ProviderConfigError("credentials in AEGIS_LLM_BASE are refused")
        if not (key or "").strip():
            raise ProviderConfigError("AEGIS_LLM_KEY is required for the https provider")
        if max_bytes < 1:
            raise ProviderConfigError("max_bytes must be positive")
        self._host = parsed.hostname
        self._port = parsed.port or 443
        path = parsed.path.rstrip("/")
        self._path = (path or "") + "/chat/completions"
        self._key = key
        self._model = model
        self._max_bytes = max_bytes
        self._timeout_s = float(timeout_s)

    def __repr__(self) -> str:
        return (f"HttpProvider(host={self._host!r}, port={self._port}, "
                f"path={self._path!r}, model={self._model!r}, key=<redacted>)")

    @property
    def model(self) -> str:
        return self._model

    def _ctx(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def _result(self, started: float, *, text: str = "", error: str | None = None,
                http_status: int | None = None, usage: dict | None = None,
                retry_after_s: float | None = None,
                model: str | None = None) -> ProviderResult:
        return ProviderResult(text=text, provider=self.provider, model=model or self._model,
                              latency_ms=_elapsed_ms(started), error=error,
                              http_status=http_status, usage=usage,
                              retry_after_s=retry_after_s)

    def _response_model(self, payload) -> str:
        """Model that actually served the request (aliases may resolve elsewhere)."""
        return self._model

    def _headers(self) -> dict:
        return {"Content-Type": "application/json", "Accept": "application/json",
                "Authorization": f"Bearer {self._key}"}

    def _body(self, system: str, user: str) -> bytes:
        return json.dumps({
            "model": self._model,
            "temperature": 0,
            "max_tokens": MAX_OUTPUT_TOKENS,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }).encode("utf-8")

    def _text_from(self, payload) -> str | None:
        try:
            text = payload["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            return None
        return text if isinstance(text, str) else None

    def complete(self, system: str, user: str, *,
                 timeout_s: float | None = None) -> ProviderResult:
        started = time.monotonic()
        if len(user.encode("utf-8")) > MAX_INPUT_BYTES:
            # Reject before serialization/connection; never truncate the prompt.
            return self._result(started, error="input_too_large")
        budget = float(self._timeout_s if timeout_s is None else timeout_s)
        deadline = started + budget
        body = self._body(system, user)
        headers = self._headers()
        conn = None
        try:
            if time.monotonic() > deadline:
                raise socket.timeout("deadline")
            conn = http.client.HTTPSConnection(
                self._host, self._port, timeout=max(0.1, deadline - time.monotonic()),
                context=self._ctx())
            conn.request("POST", self._path, body=body, headers=headers)
            resp = conn.getresponse()
            status = resp.status
            if not 200 <= status < 300:
                return self._result(started, error="http_error", http_status=status,
                                    retry_after_s=_retry_after_s(
                                        resp.getheader("Retry-After")))
            raw, over = _read_capped(resp, deadline, self._max_bytes)
            if over:
                return self._result(started, error="oversize", http_status=status)
        except (socket.timeout, TimeoutError):
            return self._result(started, error="timeout")
        except (ssl.SSLError, OSError):
            return self._result(started, error="unavailable")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        try:
            payload = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return self._result(started, error="empty", http_status=status)
        text = self._text_from(payload)
        if not text or not text.strip():
            return self._result(started, error="empty", http_status=status)
        return self._result(started, text=text, http_status=status,
                            usage=_numeric_usage(payload.get("usage")),
                            model=self._response_model(payload))


class GeminiProvider(HttpProvider):
    """Google Gemini Interactions API over the existing hardened HTTPS transport.

    Advisory only: no tools, no server-side state, no streaming, bounded output.
    The API key is read from GEMINI_API_KEY by ``from_env`` and never logged.
    """

    provider = "gemini"

    def __init__(self, *, key: str, model: str = GEMINI_MODEL,
                 max_bytes: int = MAX_RESPONSE_BYTES,
                 timeout_s: float = DEFAULT_TIMEOUT_S):
        _validate_gemini_model(model)
        if not (key or "").strip():
            raise ProviderConfigError("GEMINI_API_KEY is required for the Gemini provider")
        super().__init__(base=f"https://{GEMINI_HOST}", key=key, model=model,
                         max_bytes=max_bytes, timeout_s=timeout_s)
        self._path = GEMINI_PATH

    def __repr__(self) -> str:
        return (f"GeminiProvider(host={self._host!r}, path={self._path!r}, "
                f"model={self._model!r}, key=<redacted>)")

    def _headers(self) -> dict:
        return {"Content-Type": "application/json", "Accept": "application/json",
                "x-goog-api-key": self._key}

    def _body(self, system: str, user: str) -> bytes:
        # The validated prompt is serialized verbatim. The byte ceiling is
        # enforced in complete() before this builder, so no post-validation
        # truncation or normalization is possible here.
        return json.dumps({
            "model": self._model,
            "input": user,
            "system_instruction": system,
            # Thinking tokens share the output budget; without this the final
            # answer is often cut off mid-sentence.
            "generation_config": {"max_output_tokens": MAX_OUTPUT_TOKENS,
                                  "thinking_level": "low"},
            "store": False,
            "stream": False,
        }).encode("utf-8")

    def _response_model(self, payload) -> str:
        actual = payload.get("model") if isinstance(payload, dict) else None
        return actual.strip() if isinstance(actual, str) and actual.strip() else self._model

    def _text_from(self, payload) -> str | None:
        direct = payload.get("output_text") if isinstance(payload, dict) else None
        if isinstance(direct, str) and direct.strip():
            return direct
        parts: list[str] = []
        for key in ("outputs", "steps"):
            steps = payload.get(key) if isinstance(payload, dict) else None
            if not isinstance(steps, list):
                continue
            for step in steps:
                if not isinstance(step, dict):
                    continue
                if step.get("type") not in (None, "model_output"):
                    continue
                for item in step.get("content") or []:
                    if isinstance(item, dict):
                        text = item.get("text")
                        if isinstance(text, str) and text.strip():
                            parts.append(text)
        joined = "\n".join(parts).strip()
        return joined or None


class FallbackProvider:
    """One bounded failover with a short per-model cooldown; advisory only."""

    TRANSIENT_STATUS = frozenset({429, 503})

    def __init__(self, primary: Provider, secondary: Provider,
                 cooldown_s: float = COOLDOWN_S):
        self.primary, self.secondary = primary, secondary
        self.provider = primary.provider
        self.model = primary.model
        self._cooldown_s = max(0.0, float(cooldown_s))
        self._blocked_until: dict[int, float] = {}
        self._lock = threading.Lock()

    def __repr__(self) -> str:
        return (f"FallbackProvider(primary={self.primary!r}, "
                f"secondary={self.secondary!r})")

    @staticmethod
    def _transient(result: ProviderResult) -> bool:
        return (result.error == "timeout" or
                (result.error == "http_error" and result.http_status
                 in FallbackProvider.TRANSIENT_STATUS))

    def _cooling(self, provider: Provider) -> bool:
        with self._lock:
            return self._blocked_until.get(id(provider), 0.0) > time.monotonic()

    def _cool(self, provider: Provider) -> None:
        if self._cooldown_s <= 0:
            return
        with self._lock:
            self._blocked_until[id(provider)] = time.monotonic() + self._cooldown_s

    @staticmethod
    def _skipped(provider: Provider) -> ProviderResult:
        return ProviderResult("", getattr(provider, "provider", "gemini"),
                              getattr(provider, "model", "unknown"), 0,
                              error="cooldown")

    def complete(self, system: str, user: str, *,
                 timeout_s: float | None = None) -> ProviderResult:
        primary_skipped = self._cooling(self.primary)
        if primary_skipped:
            result = self._skipped(self.primary)
        else:
            result = self.primary.complete(system, user, timeout_s=timeout_s)
            if self._transient(result):
                self._cool(self.primary)
        if result.ok or (not primary_skipped and not self._transient(result)):
            return result
        if self._cooling(self.secondary):
            return self._skipped(self.secondary)
        result = self.secondary.complete(system, user, timeout_s=timeout_s)
        if self._transient(result):
            self._cool(self.secondary)
        return result


def _read_capped(resp, deadline: float, cap: int) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    while True:
        if time.monotonic() > deadline:
            raise socket.timeout("deadline")
        chunk = resp.read(_READ_CHUNK)
        if not chunk:
            return b"".join(chunks), False
        total += len(chunk)
        if total > cap:
            return b"", True
        chunks.append(chunk)


def _opencode_model_ref(model: str) -> tuple[str, str, str]:
    name = model.strip()
    provider_id, sep, model_id = name.partition("/")
    if not sep:
        provider_id, model_id = "opencode", name
    variant = ""
    if "#" in model_id:
        model_id, variant = model_id.split("#", 1)
    provider_id, model_id, variant = (provider_id.strip(), model_id.strip(),
                                      variant.strip())
    if not provider_id or not model_id:
        raise ProviderConfigError("AEGIS_LLM_MODEL must be provider/model for OpenCode")
    return provider_id, model_id, variant


class OpenCodeProvider:
    """Explicit opt-in client for the loopback OpenCode generate/text API."""

    provider = "opencode"

    def __init__(self, *, base: str, model: str, password: str = "",
                 max_bytes: int = MAX_RESPONSE_BYTES,
                 timeout_s: float = DEFAULT_TIMEOUT_S):
        parsed = urlsplit((base or "").strip())
        if parsed.scheme not in ("http", "https"):
            raise ProviderConfigError(
                "AEGIS_LLM_OPENCODE_BASE must be an http(s) loopback URL")
        host = (parsed.hostname or "").lower().rstrip(".")
        if host not in OPENCODE_LOOPBACK_HOSTS:
            raise ProviderConfigError(
                "AEGIS_LLM_OPENCODE_BASE must use localhost, 127.0.0.1, or ::1")
        if parsed.username or parsed.password:
            raise ProviderConfigError("credentials in AEGIS_LLM_OPENCODE_BASE are refused")
        if max_bytes < 1:
            raise ProviderConfigError("max_bytes must be positive")
        name = (model or "").strip()
        if not name:
            raise ProviderConfigError("AEGIS_LLM_MODEL or AEGIS_LLM_MODELS is required")
        if not password or not password.strip():
            raise ProviderConfigError("AEGIS_LLM_OPENCODE_PASSWORD is required")
        provider_id, model_id, variant = _opencode_model_ref(name)
        self._host = host
        self._port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._secure = parsed.scheme == "https"
        self._path = parsed.path.rstrip("/") + OPENCODE_PATH
        self._model = name
        self._model_ref = {"providerID": provider_id, "id": model_id}
        if variant:
            self._model_ref["variant"] = variant
        self._password = password
        self._max_bytes = max_bytes
        self._timeout_s = float(timeout_s)

    def __repr__(self) -> str:
        return (f"OpenCodeProvider(host={self._host!r}, port={self._port}, "
                f"path={self._path!r}, model={self._model!r}, password=<redacted>)")

    @property
    def model(self) -> str:
        return self._model

    def _ctx(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def _result(self, started: float, *, text: str = "", error: str | None = None,
                http_status: int | None = None, usage: dict | None = None) -> ProviderResult:
        return ProviderResult(text=text, provider=self.provider, model=self._model,
                              latency_ms=_elapsed_ms(started), error=error,
                              http_status=http_status, usage=usage)

    def _headers(self) -> dict:
        auth = base64.b64encode(
            f"{OPENCODE_AUTH_USERNAME}:{self._password}".encode("utf-8")
        ).decode("ascii")
        return {"Content-Type": "application/json", "Accept": "application/json",
                "Authorization": f"Basic {auth}"}

    def _body(self, system: str, user: str) -> bytes:
        return json.dumps({"prompt": f"{system}\n\n{user}\n", "model": self._model_ref},
                          ensure_ascii=False).encode("utf-8")

    @staticmethod
    def _text_from(payload) -> str | None:
        data = payload.get("data") if isinstance(payload, dict) else None
        text = data.get("text") if isinstance(data, dict) else None
        return text if isinstance(text, str) and text.strip() else None

    def complete(self, system: str, user: str, *,
                 timeout_s: float | None = None) -> ProviderResult:
        started = time.monotonic()
        budget = float(self._timeout_s if timeout_s is None else timeout_s)
        deadline = started + budget
        body = self._body(system, user)
        headers = self._headers()
        conn = None
        try:
            if time.monotonic() > deadline:
                raise socket.timeout("deadline")
            remaining = max(0.1, deadline - time.monotonic())
            if self._secure:
                conn = http.client.HTTPSConnection(self._host, self._port,
                                                   timeout=remaining, context=self._ctx())
            else:
                conn = http.client.HTTPConnection(self._host, self._port,
                                                  timeout=remaining)
            conn.request("POST", self._path, body=body, headers=headers)
            resp = conn.getresponse()
            status = resp.status
            if not 200 <= status < 300:
                return self._result(started, error="http_error", http_status=status)
            raw, over = _read_capped(resp, deadline, self._max_bytes)
            if over:
                return self._result(started, error="oversize", http_status=status)
        except (socket.timeout, TimeoutError):
            return self._result(started, error="timeout")
        except (ssl.SSLError, OSError):
            return self._result(started, error="unavailable")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        try:
            payload = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return self._result(started, error="empty", http_status=status)
        text = self._text_from(payload)
        if not text:
            return self._result(started, error="empty", http_status=status)
        return self._result(started, text=text, http_status=status,
                            usage=_numeric_usage(payload.get("usage")))


def _split_cmd(cmd: str | Sequence[str]) -> list[str]:
    if not isinstance(cmd, str):
        return [str(part) for part in cmd]
    parts = shlex.split(cmd, posix=(os.name != "nt"))
    if os.name == "nt":
        parts = [p[1:-1] if len(p) > 1 and p[0] == p[-1] == '"' else p for p in parts]
    return parts


class CliProvider:
    """Local model CLI. Prompt on stdin, capped stdout, killed at the deadline."""

    provider = "cli"

    def __init__(self, *, cmd: str | Sequence[str], model: str,
                 max_bytes: int = MAX_RESPONSE_BYTES,
                 timeout_s: float = DEFAULT_TIMEOUT_S):
        parts = _split_cmd(cmd)
        if not parts or not parts[0].strip():
            raise ProviderConfigError("AEGIS_LLM_CMD is empty")
        if max_bytes < 1:
            raise ProviderConfigError("max_bytes must be positive")
        self._argv = [part.replace("{model}", model) for part in parts]
        self._model = model
        self._max_bytes = max_bytes
        self._timeout_s = float(timeout_s)

    def __repr__(self) -> str:
        return f"CliProvider(argv={self._argv!r}, model={self._model!r})"

    @property
    def model(self) -> str:
        return self._model

    def complete(self, system: str, user: str, *,
                 timeout_s: float | None = None) -> ProviderResult:
        started = time.monotonic()
        budget = float(self._timeout_s if timeout_s is None else timeout_s)
        prompt = f"{system}\n\n{user}\n"
        try:
            # shortcut: stdout is buffered by subprocess before the cap check, so a
            # hostile CLI can allocate up to its own output size; upgrade to a
            # streaming read if untrusted CLI commands are ever allowed.
            proc = subprocess.run(self._argv, input=prompt.encode("utf-8"),
                                  capture_output=True, timeout=budget)
        except subprocess.TimeoutExpired:
            return ProviderResult("", self.provider, self._model,
                                  _elapsed_ms(started), error="timeout")
        except OSError:
            return ProviderResult("", self.provider, self._model,
                                  _elapsed_ms(started), error="unavailable")
        if proc.returncode != 0:
            return ProviderResult("", self.provider, self._model,
                                  _elapsed_ms(started), error="unavailable")
        out = proc.stdout or b""
        if len(out) > self._max_bytes:
            return ProviderResult("", self.provider, self._model,
                                  _elapsed_ms(started), error="oversize")
        text = out.decode("utf-8", "replace")
        if not text.strip():
            return ProviderResult("", self.provider, self._model,
                                  _elapsed_ms(started), error="empty")
        return ProviderResult(text, self.provider, self._model, _elapsed_ms(started))


class FakeProvider:
    """Scripted provider for offline tests. Replies are consumed in order."""

    def __init__(self, replies: Iterable[ProviderResult], *,
                 provider: str = "fake", model: str = "fake-1"):
        self._replies = list(replies)
        if not self._replies:
            raise ValueError("FakeProvider needs at least one reply")
        self.provider = provider
        self.model = model
        self.calls: list[dict] = []
        self._index = 0

    def complete(self, system: str, user: str, *,
                 timeout_s: float | None = None) -> ProviderResult:
        self.calls.append({"system": system, "user": user, "timeout_s": timeout_s})
        reply = self._replies[min(self._index, len(self._replies) - 1)]
        self._index += 1
        return reply


def _env_timeout(env) -> float:
    raw = (env.get("AEGIS_LLM_TIMEOUT") or "").strip()
    if not raw:
        return DEFAULT_TIMEOUT_S
    try:
        value = float(raw)
    except ValueError:
        raise ProviderConfigError("AEGIS_LLM_TIMEOUT must be a number") from None
    return min(MAX_TIMEOUT_S, max(MIN_TIMEOUT_S, value))


def selected_provider(env=None) -> str:
    """Return the explicit provider selector; absent means offline."""
    env = os.environ if env is None else env
    raw = (env.get(SELECTOR_ENV) or "").strip().lower()
    if not raw:
        return PROVIDER_OFFLINE
    if raw not in SUPPORTED_PROVIDERS:
        raise ProviderConfigError(
            "AEGIS_LLM_PROVIDER must be one of: " + ", ".join(SUPPORTED_PROVIDERS))
    return raw


def _required_text(env, name: str) -> str:
    value = (env.get(name) or "").strip()
    if not value:
        raise ProviderConfigError(f"{name} is required")
    return value


def _required_secret(env, name: str) -> str:
    value = env.get(name) or ""
    if not value.strip():
        raise ProviderConfigError(f"{name} is required")
    return value


def from_env(env=None) -> Provider:
    """Build exactly the explicitly selected provider; no call, no fallback."""
    env = os.environ if env is None else env
    selection = selected_provider(env)
    if selection == PROVIDER_OFFLINE:
        return OfflineProvider()
    timeout_s = _env_timeout(env)
    if selection == PROVIDER_GEMINI:
        key = _required_secret(env, "GEMINI_API_KEY")
        raw_model = env.get("AEGIS_LLM_MODEL")
        _validate_gemini_model(raw_model)
        return GeminiProvider(key=key, model=raw_model, timeout_s=timeout_s)
    model = _required_text(env, "AEGIS_LLM_MODEL")
    if selection == PROVIDER_OPENCODE:
        return OpenCodeProvider(
            base=_required_text(env, "AEGIS_LLM_OPENCODE_BASE"),
            model=model,
            password=_required_secret(env, "AEGIS_LLM_OPENCODE_PASSWORD"),
            timeout_s=timeout_s)
    if selection == PROVIDER_CLI:
        return CliProvider(cmd=_required_text(env, "AEGIS_LLM_CMD"),
                           model=model, timeout_s=timeout_s)
    return HttpProvider(base=_required_text(env, "AEGIS_LLM_BASE"),
                        key=_required_secret(env, "AEGIS_LLM_KEY"),
                        model=model, timeout_s=timeout_s)


def resolve_provider_descriptor(*, live_allowed: bool, env=None) -> ProviderDescriptor:
    """Resolve live authorization once; no later env read may change identity."""
    if live_allowed is not True:
        return ProviderDescriptor(PROVIDER_OFFLINE, "none", DEFAULT_TIMEOUT_S, False)
    env = os.environ if env is None else env
    selection = selected_provider(env)
    if selection != PROVIDER_GEMINI:
        raise ProviderConfigError("live synthetic analysis requires the Gemini provider")
    model = env.get("AEGIS_LLM_MODEL")
    _validate_gemini_model(model)
    return ProviderDescriptor(selection, str(model).strip(), _env_timeout(env), True,
                              _required_secret(env, "GEMINI_API_KEY"))


def provider_from_descriptor(descriptor: ProviderDescriptor) -> Provider:
    """Build only the exact provider named by an immutable descriptor."""
    if not isinstance(descriptor, ProviderDescriptor):
        raise ProviderConfigError("provider descriptor is unavailable")
    if descriptor.live_allowed is not True or descriptor.provider == PROVIDER_OFFLINE:
        return OfflineProvider()
    if descriptor.provider != PROVIDER_GEMINI:
        raise ProviderConfigError("descriptor does not authorize a trusted provider")
    _validate_gemini_model(descriptor.model)
    return GeminiProvider(key=descriptor.api_key, model=descriptor.model,
                          timeout_s=descriptor.timeout_s)


def verify_trusted_provider(provider, descriptor: ProviderDescriptor) -> bool:
    """Exact trusted type and private fields; public attributes are not proof."""
    if not isinstance(descriptor, ProviderDescriptor) \
            or descriptor.live_allowed is not True \
            or descriptor.provider != PROVIDER_GEMINI:
        return False
    if type(provider) is not GeminiProvider:  # rejects wrappers, fallbacks and fakes
        return False
    return (provider.provider == PROVIDER_GEMINI
            and provider.model == descriptor.model
            and getattr(provider, "_model", None) == descriptor.model
            and getattr(provider, "_host", None) == GEMINI_HOST
            and getattr(provider, "_path", None) == GEMINI_PATH
            and getattr(provider, "_key", None) == descriptor.api_key)
