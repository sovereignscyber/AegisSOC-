"""AegisSOC Dashboard V2 — independent HTTP service bound to 127.0.0.1:8100.

Bind address is overridable with AEGIS_V2_BIND. Stdlib-only, additive, and
never starts/reconfigures the legacy :8099 dashboard.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
import traceback
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engines"))

import soc_integration as si  # noqa: E402
from soc_chatbot import OfflineProvider  # noqa: E402
from wazuh_api import WazuhClient, WazuhError  # noqa: E402
import virustotal as vt  # noqa: E402
import aegis_fwctl as fwctl  # noqa: E402

from . import __version__  # noqa: E402
from .ai_worker import AIL1Worker, ProductionProvenanceVerifier, provider_status_snapshot  # noqa: E402
from .data import DataReader  # noqa: E402
from .integrity import MANIFEST_PATH, RuntimeIntegrity  # noqa: E402
from .l2_investigation import L2InvestigationService  # noqa: E402
from .service import V2SocService  # noqa: E402
from .ui import CSS, HTML, JS  # noqa: E402

HOST = os.environ.get("AEGIS_V2_BIND", "127.0.0.1")
PORT = 8100
MAX_BODY = 65536
WAZUH_CACHE_SECONDS = 300
TELEMETRY_SOURCE = {"kind": "stored-jsonl", "live": False,
                    "note": "Dashboard telemetry is read from AegisSOC JSONL stores, not the Wazuh Manager API."}


def _stderr(text: str) -> None:
    """A detached launcher can close stderr; never kill a request over logging."""
    try:
        sys.stderr.write(text)
    except (OSError, ValueError):
        pass


_SIGNATURE_RE = re.compile(r"^sha256=[0-9a-fA-F]{64}$")
_WEBHOOK_OBJECTS = ("agent", "rule", "severity", "timestamps", "asset",
                   "red_team", "mitre", "correlation", "response", "data",
                   "indicators", "enrichment")


def _webhook_secret() -> str:
    """Read only AEGIS_WEBHOOK_SECRET: process env, else one exact vars.env line.

    conf/vars.env holds unrelated secrets, so only that assignment is read;
    nothing is loaded into the process environment. The value is never logged.
    """
    value = (os.environ.get("AEGIS_WEBHOOK_SECRET") or "").strip()
    if value:
        return value
    try:
        lines = (ROOT / "conf" / "vars.env").read_text(
            encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    for line in lines:
        key, sep, raw = line.strip().partition("=")
        if not sep or key.strip() != "AEGIS_WEBHOOK_SECRET":
            continue
        raw = raw.strip()
        if not raw:
            return ""
        if raw[0] in "\"'":
            if len(raw) < 2 or raw[-1] != raw[0]:
                return ""
            raw = raw[1:-1].strip()
        if not raw or any(ord(ch) < 32 for ch in raw):
            return ""
        return raw
    return ""


def _bounded_json(value, depth: int = 0) -> bool:
    """Bound nesting and container breadth; JSON scalars carry no risk."""
    if depth > 12:
        return False
    if isinstance(value, dict):
        return (len(value) <= 500 and all(
            isinstance(k, str) and len(k) <= 256 and _bounded_json(v, depth + 1)
            for k, v in value.items()))
    if isinstance(value, list):
        return len(value) <= 2000 and all(_bounded_json(v, depth + 1) for v in value)
    return isinstance(value, (str, int, float, bool, type(None)))


def _validate_wazuh_payload(payload: dict) -> None:
    if payload.get("schema") != "aegis.alert.v3" or payload.get("source") != "wazuh":
        raise si.SocError("unsupported alert payload")
    event_id = payload.get("event_id")
    if not isinstance(event_id, str) or not event_id.strip() or len(event_id) > 256:
        raise si.SocError("invalid event id")
    if not _bounded_json(payload):
        raise si.SocError("unsupported payload structure")
    for name in _WEBHOOK_OBJECTS:
        if name in payload and payload[name] is not None and not isinstance(payload[name], dict):
            raise si.SocError("invalid payload field")
    for name in ("incident_key", "forwarded_at", "manager", "location", "timestamp"):
        if payload.get(name) is not None and not isinstance(payload[name], str):
            raise si.SocError("invalid payload field")

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; "
       "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'")
HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cache-Control": "no-store",
}


def load_users() -> si.UserStore:
    """Credentials come from the environment only; no defaults are hardcoded."""
    raw = os.environ.get("AEGIS_V2_USERS") or os.environ.get("AEGIS_SOC_USERS")
    if raw:
        try:
            users = json.loads(raw)
        except ValueError as exc:
            raise RuntimeError("AEGIS_V2_USERS is not valid JSON") from exc
        if not isinstance(users, dict) or not users:
            raise RuntimeError("AEGIS_V2_USERS must be a non-empty object")
        return si.UserStore(users)
    user = os.environ.get("AEGIS_V2_USER") or os.environ.get("AEGIS_TRIAGE_USER")
    password = os.environ.get("AEGIS_V2_PASS") or os.environ.get("AEGIS_TRIAGE_PASS")
    if not user or not password:
        raise RuntimeError("set AEGIS_V2_USERS (JSON) or AEGIS_V2_USER/AEGIS_V2_PASS")
    return si.UserStore({user: {**si.hash_password(password), "role": "admin"}})


class RateLimiter:
    """Small in-process sliding window; key is authenticated user or peer IP."""

    def __init__(self, get_limit: int = 180, post_limit: int = 45, window_s: int = 60):
        self.limits = {"GET": get_limit, "POST": post_limit}
        self.window = window_s
        self.buckets: dict[tuple[str, str], deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key: str, method: str) -> bool:
        limit = self.limits.get(method, 30)
        now = time.monotonic()
        bucket = self.buckets[(key, method)]
        with self.lock:
            while bucket and bucket[0] <= now - self.window:
                bucket.popleft()
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True


class V2Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AegisSOC-V2"
    sys_version = ""

    # injected by the server
    service: V2SocService
    reader: DataReader
    integrity: RuntimeIntegrity
    users: si.UserStore
    limiter: RateLimiter
    worker: AIL1Worker | None = None
    l2: L2InvestigationService | None = None

    def log_message(self, fmt: str, *args):
        _stderr(f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} "
                f"v2 {self.address_string()} {fmt % args}\n")

    # -- low-level ------------------------------------------------------------
    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in HEADERS.items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, value, code: int = 200):
        self._send(code, json.dumps(value, ensure_ascii=False, default=str).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _error(self, exc: Exception):
        entry = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 "type": type(exc).__name__, "path": self.path.split("?")[0]}
        self.server.errors.append(entry)
        if isinstance(exc, si.AuthorizationError):
            self._json({"error": str(exc)}, 403)
        elif isinstance(exc, (si.SocError, ValueError)):
            self._json({"error": str(exc)[:300]}, 400)
        else:
            _stderr("".join(traceback.format_exception_only(type(exc), exc)))
            self._json({"error": "internal error", "type": type(exc).__name__}, 500)

    def _credentials(self):
        return si.basic_credentials(self.headers.get("Authorization") or "")

    def _actor(self):
        creds = self._credentials()
        return self.users.authenticate(*creds) if creds else None

    def _client_key(self, actor) -> str:
        return actor["username"] if actor else self.client_address[0]

    def _gate(self, *, csrf: bool = False):
        actor = self._actor()
        if actor is None:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="AegisSOC V2"')
            self.send_header("Content-Length", "0")
            for key, value in HEADERS.items():
                self.send_header(key, value)
            self.end_headers()
            return None
        if not self.limiter.allow(self._client_key(actor), self.command):
            self._json({"error": "rate limit exceeded"}, 429)
            return None
        if csrf:
            origin = self.headers.get("Origin")
            host = self.headers.get("Host")
            if origin and host and urlsplit(origin).netloc != host:
                self._json({"error": "origin mismatch"}, 403)
                return None
            token = self.headers.get("X-CSRF-Token", "")
            if not self.service.sessions.validate(actor["username"], token):
                self._json({"error": "invalid or missing CSRF token"}, 403)
                return None
        return actor

    def _deliver_alert(self, payload: dict) -> None:
        """Hand an accepted alert to the AI L1 outbox without rejecting it.

        Webhook payload metadata never grants synthetic eligibility; the worker
        binds this delivery as production unless a provisioned verifier says otherwise.
        """
        event_id = str(payload.get("event_id") or "").strip()
        worker = self.worker
        if worker is None:
            self.service.delivery.mark_worker_unavailable(event_id, payload)
            return
        deliver = getattr(worker, "deliver", None)
        if callable(deliver):
            if not deliver(payload):
                _stderr("v2 ai-l1 enqueue deferred: durable delivery state recorded\n")
            return
        try:
            worker.enqueue(payload)
        except Exception:
            self.service.delivery.mark_failed(event_id, "ENQUEUE_UNAVAILABLE")
            _stderr("v2 ai-l1 enqueue deferred: durable delivery state recorded\n")

    def _wazuh_webhook(self):
        """HMAC-authenticated, browser-independent ingestion from the forwarder."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            return self._json({"error": "invalid request"}, 400)
        if length <= 0:
            return self._json({"error": "invalid request"}, 400)
        if length > MAX_BODY:
            return self._json({"error": "payload too large"}, 413)
        raw = self.rfile.read(length)
        if len(raw) != length:
            return self._json({"error": "invalid request"}, 400)
        secret = _webhook_secret()
        supplied = (self.headers.get("X-Aegis-Signature") or "").strip()
        if not secret or not _SIGNATURE_RE.fullmatch(supplied):
            return self._json({"error": "unauthorized"}, 401)
        expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw,
                                       hashlib.sha256).hexdigest()
        if not hmac.compare_digest(supplied.lower(), expected):
            return self._json({"error": "unauthorized"}, 401)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return self._json({"error": "invalid payload"}, 400)
        if not isinstance(payload, dict):
            return self._json({"error": "invalid payload"}, 400)
        try:
            _validate_wazuh_payload(payload)
            result = self.service.ingest_wazuh_event(payload)
        except si.SocError:
            return self._json({"error": "invalid payload"}, 400)
        # Queueing stays best-effort, but every accepted alert now leaves a
        # durable delivery record that reconciliation can safely retry.
        if result.get("accepted"):
            self._deliver_alert(payload)
        return self._json({"status": result["status"], "event_id": result["event_id"]})

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            raise si.SocError("invalid content length")
        if length <= 0 or length > MAX_BODY:
            raise si.SocError("invalid request size")
        try:
            body = json.loads(self.rfile.read(length))
        except (ValueError, UnicodeDecodeError):
            raise si.SocError("bad json")
        if not isinstance(body, dict):
            raise si.SocError("request body must be an object")
        return body

    def _wazuh_status(self) -> dict:
        now = time.monotonic()
        cached = getattr(self.server, "wazuh_cache", None)
        if cached and now - cached[0] < WAZUH_CACHE_SECONDS:
            status = dict(cached[1])
            status["cache_status"] = "cached"
            status["live"] = False
            if status.get("authenticated"):
                status["source"] = "wazuh-api-cached"
            return status
        try:
            status = WazuhClient.from_env().status(include_alerts=True)
            allowed = {"configured", "authenticated", "connected", "live_data", "source",
                       "url", "manager", "agents_available", "agents_total", "agents_online",
                       "agents_offline", "agents_inventory", "agents_truncated",
                       "agents_note", "alerts", "note"}
            status = {key: value for key, value in status.items() if key in allowed}
            status["live"] = bool(status.get("authenticated"))
            status["cache_status"] = "fresh" if status["live"] else "unavailable"
            status["checked_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            if status["live"]:
                self.server.wazuh_last_success = status["checked_at"]
        except (WazuhError, ValueError) as exc:
            status = {"configured": False, "authenticated": False, "live": False,
                      "cache_status": "unavailable", "note": str(exc)[:200]}
        except Exception as exc:
            status = {"configured": False, "authenticated": False, "live": False,
                      "cache_status": "unavailable",
                      "note": f"{type(exc).__name__}: status unavailable"}
        if not status.get("authenticated"):
            status["source"] = "stored-jsonl-only"
        if not (status.get("alerts") or {}).get("available"):
            # Wazuh API v4 has no raw-alert endpoint; use the live webhook feed,
            # never stored JSONL presented as an API result.
            try:
                status["alerts"] = dict(
                    self.reader.wazuh_live_alerts(), source="aegis-webhook",
                    note="Wazuh API has no raw-alert endpoint; count from live webhook feed")
            except Exception:
                status.setdefault("alerts", {"available": False, "note": "live alerts unavailable"})
        status["last_successful_sync"] = getattr(self.server, "wazuh_last_success", None)
        self.server.wazuh_cache = (now, status)
        return status

    def _ai_status(self) -> dict:
        worker = self.worker
        if worker is not None:
            status = getattr(worker, "provider_status", None)
            if callable(status):
                return status()
            return provider_status_snapshot(
                provider=getattr(worker, "provider", None),
                live_allowed=bool(getattr(worker, "live_allowed", False)))
        inner = getattr(getattr(self.service.copilot, "provider", None), "inner", None)
        return provider_status_snapshot(provider=inner, worker_present=False)

    def _ai_l1_status(self) -> dict:
        worker = self.worker
        if worker is None:
            status = self._ai_status()
            status["note"] = "V2 AI L1 worker is not attached to this server."
            status["jobs"] = []
            status["reports"] = []
            status["delivery"] = self.service.delivery.summary()
            return status
        status = worker.status()
        status["jobs"] = worker.jobs()
        status["reports"] = worker.reports()
        return status

    def _l2_context(self, incident_id: str):
        detail = self.service.incident_details(incident_id)
        evidence = detail.get("evidence") or self.service.gather_evidence(
            detail.get("source_event_ids") or detail.get("evidence_refs") or [])
        return detail, evidence

    # -- GET ------------------------------------------------------------------
    def do_GET(self):
        try:
            parts = urlsplit(self.path)
            path = parts.path
            query = parse_qs(parts.query)
            one = lambda key, default="": (query.get(key) or [default])[0]

            if path == "/healthz":
                actor = self._actor()
                if not self.limiter.allow(self._client_key(actor), "GET"):
                    return self._json({"error": "rate limit exceeded"}, 429)
                return self._json({"ok": True, "service": "aegissoc-v2", "version": __version__})
            if path == "/":
                if self._gate() is None:
                    return
                return self._send(200, HTML.encode("utf-8"), "text/html; charset=utf-8")
            if path == "/static/v2.css":
                if self._gate() is None:
                    return
                return self._send(200, CSS.encode("utf-8"), "text/css; charset=utf-8")
            if path == "/static/v2.js":
                if self._gate() is None:
                    return
                return self._send(200, JS.encode("utf-8"), "application/javascript; charset=utf-8")
            if path == "/favicon.ico":
                return self._send(204, b"", "image/x-icon")

            actor = self._gate()
            if actor is None:
                return
            if path == "/api/v2/session":
                return self._json({
                    "user": actor["username"], "role": actor["role"],
                    "csrf_token": self.service.sessions.issue(actor["username"]),
                    "version": __version__, "bind": f"{HOST}:{PORT}",
                })
            if path == "/api/v2/bootstrap":
                ai_status = self._ai_status()
                return self._json({
                    "session": {"user": actor["username"], "role": actor["role"],
                                "csrf_token": self.service.sessions.issue(actor["username"])},
                    "version": __version__, "bind": f"{HOST}:{PORT}",
                    "suggested": list(si.SUGGESTED_QUESTIONS),
                    "capabilities": {
                        "chat": True,
                        "chat_live_ai": ai_status["live_inference_enabled"],
                        "arabic": True, "evidence_references": True,
                        "soar_execution": False, "threat_intel_live_lookups": bool(vt.key_from_env()),
                        "streaming_ai": False,
                        "ai_l1_escalation": ai_status["enabled"],
                    },
                    "data_health": self.reader.data_health(),
                    "telemetry_source": TELEMETRY_SOURCE,
                    "wazuh": self._wazuh_status(),
                    "integrity": {
                        "verified": self.integrity.verify()["verified"],
                        "fingerprint": self.integrity.fingerprint,
                    },
                })
            if path == "/api/v2/overview":
                return self._json(self.reader.overview(self.service.all_incidents()))
            if path == "/api/v2/events":
                return self._json(self.reader.events(
                    q=one("q"), severity=one("severity"), host=one("host"),
                    src=one("src"), dst=one("dst"), user=one("user"),
                    category=one("category"), rule=one("rule"),
                    date_from=one("from"), date_to=one("to"),
                    limit=one("limit", "50"), offset=one("offset", "0")))
            match = re.fullmatch(r"/api/v2/events/([^/]+)/trace", path)
            if match:
                found = self.reader.trace(match.group(1))
                return self._json(found if found else {"error": "event not found"},
                                  200 if found else 404)
            match = re.fullmatch(r"/api/v2/events/([^/]+)", path)
            if match:
                found = self.reader.event(match.group(1))
                return self._json(found if found else {"error": "event not found"},
                                  200 if found else 404)
            if path == "/api/v2/incidents":
                return self._json(self.service.all_incidents())
            match = re.fullmatch(r"/api/v2/incidents/([^/]+)/l2", path)
            if match:
                if self.l2 is None:
                    return self._json({"error": "L2 investigation service unavailable"}, 503)
                return self._json(self.l2.get(match.group(1)))
            match = re.fullmatch(r"/api/v2/incidents/([^/]+)", path)
            if match:
                return self._json(self.service.incident_details(match.group(1)))
            if path == "/api/v2/analytics":
                return self._json(self.reader.analytics())
            if path == "/api/v2/endpoints":
                return self._json(self.reader.endpoints())
            if path == "/api/v2/network":
                return self._json(self.reader.network_events())
            if path == "/api/v2/web":
                return self._json(self.reader.web_events())
            if path == "/api/v2/threat-intel":
                return self._json(self.reader.threat_intel())
            if path == "/api/v2/soar":
                return self._json(self.reader.soar())
            if path == "/api/v2/reports":
                reports = self.service.store.read(si.REPORT_FILE)
                return self._json({"reports": list(reversed(reports)), "count": len(reports)})
            match = re.fullmatch(r"/api/v2/reports/([^/]+)", path)
            if match:
                found = self.service.report(match.group(1))
                return self._json(found if found else {"error": "report not found"},
                                  200 if found else 404)
            if path == "/api/v2/ai-l1/status":
                return self._json(self._ai_l1_status())
            if path == "/api/v2/ai-l1/jobs":
                worker = self.worker
                status = self._ai_status()
                jobs = worker.jobs(status=one("status"), severity=one("severity"),
                                   limit=one("limit", "50")) if worker else []
                return self._json({"jobs": jobs, "count": len(jobs),
                                   "enabled": status["enabled"],
                                   "provider_status": status})
            if path == "/api/v2/ai-l1/reports":
                worker = self.worker
                status = self._ai_status()
                reports = worker.reports(limit=one("limit", "50")) if worker else []
                return self._json({"reports": reports, "count": len(reports),
                                   "enabled": status["enabled"],
                                   "provider_status": status})
            if path == "/api/v2/audit":
                return self._json({"verified": self.service.verify_audit(),
                                   "entries": list(reversed(self.service.audit_trail()))})
            if path == "/api/v2/health":
                return self._json(self._health())
            if path == "/api/v2/settings":
                return self._json(self._settings())
            if path == "/api/v2/wazuh/status":
                return self._json(self._wazuh_status())
            if path == "/api/v2/chat/conversations":
                return self._json(self.service.conversations())
            return self._json({"error": "not found"}, 404)
        except Exception as exc:
            return self._error(exc)

    def _health(self) -> dict:
        integrity = self.integrity.verify()
        data = self.reader.data_health()
        ai = self._ai_status()
        ai["streaming"] = False
        return {
            "ok": True, "service": "AegisSOC Dashboard V2", "version": __version__,
            "bind": f"{HOST}:{PORT}", "uptime_seconds": int(time.time() - self.server.started),
            "backend_8099": {"status": "not contacted or modified by V2", "pid_touched": False},
            "integrity": integrity, "data": data,
            "telemetry_source": TELEMETRY_SOURCE, "wazuh": self._wazuh_status(),
            "ai": ai, "ai_l1": self._ai_l1_status(),
            "soar": {"execution_enabled": fwctl.adapter_state()["socket_present"],
                               "mode": "adapter-ready" if fwctl.adapter_state()["socket_present"]
                                       else "fail-closed: no authorized fwctl socket",
                               "adapter": fwctl.adapter_state()},
            "application_errors": list(reversed(self.server.errors))[-20:],
        }

    def _settings(self) -> dict:
        present = lambda *keys: all(os.environ.get(k) for k in keys)
        return {
            "bind": f"{HOST}:{PORT}", "version": __version__,
            "auth": {"configured": bool(self.service.users.users),
                     "hash": "PBKDF2-SHA256 / 200000 iterations",
                     "session_csrf": True, "rate_limit": True},
            "integrity": {"release_manifest": MANIFEST_PATH.is_file(),
                          "fingerprint": self.integrity.fingerprint},
            "config_presence": {
                "AEGIS_V2_USERS/AEGIS_SOC_USERS": present("AEGIS_V2_USERS") or present("AEGIS_SOC_USERS"),
                "AEGIS_TRIAGE_PASS": present("AEGIS_TRIAGE_PASS"),
                "AEGIS_LLM_MODEL": present("AEGIS_LLM_MODEL"),
                "AEGIS_LLM_BASE": present("AEGIS_LLM_BASE"),
                "AEGIS_LLM_KEY": present("AEGIS_LLM_KEY"),
                "AEGIS_LLM_CMD": present("AEGIS_LLM_CMD"),
                "GEMINI_API_KEY": present("GEMINI_API_KEY"),
                "VIRUSTOTAL_KEY": present("VIRUSTOTAL_KEY") or present("AEGIS_VT_API_KEY"),
                "ABUSEIPDB_KEY": present("ABUSEIPDB_KEY"),
                "OTX_KEY": present("OTX_KEY"),
            },
            "note": "Secrets are never returned or logged; only presence booleans are shown.",
            "limitations": [
                "G0 governance is NO-GO; V2 is an additive local service, not production.",
                "AI live calls require GEMINI_API_KEY or AEGIS_LLM_* and are opt-in.",
                "SOAR execution is admin-only, CSRF-gated, dry-run by default and fails closed without an authorized fwctl socket.",
                "Port 8099 and PID 4732 are outside V2's control and unverified.",
            ],
        }

    # -- POST -----------------------------------------------------------------
    def do_POST(self):
        try:
            path = urlsplit(self.path).path
            if path == "/api/v2/integrations/wazuh":
                return self._wazuh_webhook()
            actor = self._gate(csrf=True)
            if actor is None:
                return
            body = self._body()
            service = self.service
            if path == "/api/v2/threat-intel/lookup":
                si.UserStore.require(actor, "chat")
                indicator = str(body.get("indicator") or "").strip()
                if not indicator:
                    return self._json({"error": "indicator is required"}, 400)
                try:
                    result = vt.VTClient.from_env().lookup(indicator)
                except vt.VTError as exc:
                    return self._json({"status": "not_configured", "error": str(exc)[:200],
                                       "source": "virustotal", "indicator": indicator})
                return self._json(result)
            if path == "/api/v2/chat":
                return self._json(service.chat(
                    body.get("question"), actor, body.get("conversation_id"),
                    language=body.get("language", "auto")))
            match = re.fullmatch(r"/api/v2/events/([^/]+)/ai-decision", path)
            if match:
                si.UserStore.require(actor, "chat")
                detail = self.reader.event(match.group(1))
                if not detail:
                    return self._json({"error": "event not found"}, 404)
                triage = detail.get("triage") or {}
                if not triage.get("ai_decision"):
                    return self._json({"event_id": match.group(1),
                                       "status": "insufficient_evidence",
                                       "source": "triage.jsonl",
                                       "note": "No stored AI decision for this event."})
                return self._json({
                    "event_id": match.group(1), "status": "stored_decision",
                    "source": "triage.jsonl", "decision": triage["ai_decision"],
                    "verdict": triage.get("verdict_label"),
                    "confidence": triage.get("confidence"),
                    "reason": triage.get("triage_reason"),
                    "engine": triage.get("engine"), "model": triage.get("model"),
                    "scored_at": triage.get("scored_at"),
                    "advisory_only": triage.get("advisory_only", True)})
            if path == "/api/v2/soar/execute":
                si.UserStore.require(actor, "soar_execute")
                action_id = str(body.get("action_id") or "").strip()
                if not action_id:
                    return self._json({"error": "action_id is required"}, 400)
                import soar
                store = soar.Store(str(self.service.data / "icmp-soar.db"))
                try:
                    outcome = fwctl.run_action(
                        store, action_id, actor=actor,
                        dry_run=bool(body.get("dry_run", True)))
                finally:
                    store.db.close()
                return self._json(outcome)
            if path == "/api/v2/incidents":
                return self._json(service.create_incident(
                    body.get("event_ids") or [], actor, title=body.get("title", ""),
                    severity=body.get("severity", "medium"),
                    description=body.get("description", "")))
            match = re.fullmatch(r"/api/v2/incidents/([^/]+)/l2/start", path)
            if match:
                if self.l2 is None:
                    return self._json({"error": "L2 investigation service unavailable"}, 503)
                detail, evidence = self._l2_context(match.group(1))
                return self._json(self.l2.begin(match.group(1), actor, detail, evidence))
            match = re.fullmatch(r"/api/v2/incidents/([^/]+)/l2/decisions", path)
            if match:
                if self.l2 is None:
                    return self._json({"error": "L2 investigation service unavailable"}, 503)
                return self._json(self.l2.decision(
                    match.group(1), body.get("decision"), actor,
                    body.get("rationale", "")))
            match = re.fullmatch(r"/api/v2/incidents/([^/]+)/l2/evidence-requests", path)
            if match:
                if self.l2 is None:
                    return self._json({"error": "L2 investigation service unavailable"}, 503)
                return self._json(self.l2.request_evidence(
                    match.group(1), actor, type=body.get("type", ""),
                    reason=body.get("reason", ""),
                    related_hypothesis=body.get("related_hypothesis", ""),
                    expected_value=body.get("expected_value", ""),
                    priority=body.get("priority", "medium")))
            match = re.fullmatch(
                r"/api/v2/incidents/([^/]+)/l2/evidence-requests/([^/]+)/fulfill", path)
            if match:
                if self.l2 is None:
                    return self._json({"error": "L2 investigation service unavailable"}, 503)
                return self._json(self.l2.fulfill_evidence(
                    match.group(1), match.group(2), actor,
                    body.get("evidence_ref", ""), body.get("rationale", "")))
            match = re.fullmatch(r"/api/v2/incidents/([^/]+)/notes", path)
            if match:
                return self._json(service.add_note(match.group(1), body.get("text", ""), actor))
            match = re.fullmatch(r"/api/v2/incidents/([^/]+)/reports", path)
            if match:
                return self._json(service.generate_report(match.group(1), actor))
            match = re.fullmatch(r"/api/v2/reports/([^/]+)", path)
            if match:
                return self._json(service.edit_report(match.group(1), body.get("body", ""), actor))
            match = re.fullmatch(r"/api/v2/incidents/([^/]+)/review", path)
            if match:
                return self._json(service.review(
                    match.group(1), body.get("action"), actor,
                    body.get("justification", ""), body.get("report_id")))
            return self._json({"error": "not found"}, 404)
        except Exception as exc:
            return self._error(exc)


class V2Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler, *, started: float):
        super().__init__(address, handler)
        self.started = started
        self.errors: deque = deque(maxlen=100)
        self.wazuh_cache = None
        self.wazuh_last_success = None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="AegisSOC Dashboard V2 (default 127.0.0.1:8100; AEGIS_V2_BIND overrides)")
    ap.add_argument("--data", default=str(ROOT / "triage-data"), help="authoritative data directory")
    ap.add_argument("--allow-live-provider", action="store_true",
                    help="opt in to the configured external AI provider (offline by default)")
    ap.add_argument("--write-manifest", action="store_true",
                    help="write the expected release source fingerprint and exit")
    args = ap.parse_args(argv)

    integrity = RuntimeIntegrity()
    if args.write_manifest:
        payload = integrity.write_manifest()
        print(f"wrote {MANIFEST_PATH} ({payload['files_hashed'] if 'files_hashed' in payload else len(payload['files'])} files)")
        return 0

    try:
        users = load_users()
    except RuntimeError as exc:
        print(f"refusing to start: {exc}", file=sys.stderr)
        return 2
    data_dir = Path(args.data).resolve()
    if not data_dir.is_dir():
        print(f"refusing to start: data directory missing: {data_dir}", file=sys.stderr)
        return 2

    service = V2SocService(data_dir, allow_live=args.allow_live_provider)
    service.users = users  # V2 credentials win over the lab/8099 fallbacks
    reader = DataReader(data_dir)

    # AI failures never prevent V2 from serving; the webhook stays best-effort.
    # Real-alert live analysis needs a second explicit opt-in, never just env.
    production_ai = (args.allow_live_provider and
                     os.environ.get("AEGIS_ALLOW_PRODUCTION_AI", "").strip().lower()
                     in ("1", "true", "yes"))
    worker = None
    try:
        worker = AIL1Worker(
            service, reader, live_allowed=args.allow_live_provider,
            provider=None if args.allow_live_provider else OfflineProvider(),
            provenance_verifier=(
                ProductionProvenanceVerifier() if production_ai else None),
            allow_production=production_ai)
        V2Handler.worker = worker
        worker.start()
    except Exception as exc:
        V2Handler.worker = None
        _stderr(f"v2 ai-l1 worker unavailable: {type(exc).__name__}\n")

    V2Handler.service = service
    V2Handler.reader = reader
    V2Handler.l2 = L2InvestigationService(service.v2_root)
    V2Handler.integrity = integrity
    V2Handler.users = users
    V2Handler.limiter = RateLimiter()

    server = V2Server((HOST, PORT), V2Handler, started=time.time())
    print(f"AegisSOC Dashboard V2 on http://{HOST}:{PORT}/ "
          f"(fingerprint {integrity.fingerprint[:16]}; :8099 untouched)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if worker is not None:
            try:
                worker.close()
            except Exception as exc:
                _stderr(f"v2 ai-l1 worker close skipped: {type(exc).__name__}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
