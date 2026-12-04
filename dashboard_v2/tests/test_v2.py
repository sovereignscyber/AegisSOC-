"""Dashboard V2 regression and security tests (stdlib unittest only)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engines"))
sys.path.insert(0, str(ROOT))

import ai_provider  # noqa: E402
from ai_provider import GeminiProvider, ProviderResult
from soc_chatbot import OfflineProvider as ChatOfflineProvider  # noqa: E402
from dashboard_v2.app import RateLimiter, V2Handler, V2Server, load_users
from dashboard_v2.data import DataReader, normalize
from dashboard_v2.integrity import SOURCE_FILES, RuntimeIntegrity
from dashboard_v2.service import V2SocService

USERS = {
    "admin": {**__import__("soc_integration").hash_password("pw"), "role": "admin"},
    "analyst": {**__import__("soc_integration").hash_password("pw"), "role": "analyst"},
    "viewer": {**__import__("soc_integration").hash_password("pw"), "role": "viewer"},
}
INGEST = {
    "event_id": "e1", "timestamp": "2026-11-20T10:00:00Z",
    "rule": {"level": 12, "id": "100001", "description": "Brute force login",
             "groups": ["authentication"]},
    "severity": {"level": 12}, "agent": {"name": "host-a", "id": "001"},
    "data": {"srcip": "198.51.100.5", "dstuser": "root"}, "full_log": "failed password",
}
FEED = {
    "event_id": "e2", "timestamp": "2026-11-20T11:00:00Z",
    "rule": {"level": 7, "id": "100106", "description": "Auth success",
             "groups": ["authentication"]},
    "severity": {"level": 7}, "agent": {"name": "host-b", "id": "002"},
    "data": {"srcip": "198.51.100.9"}, "indicators": {"ip": ["8.8.8.8"]},
}
TRIAGE = {"event_id": "e1", "verdict": "true_positive", "triage_reason": "confirmed"}
LEGACY = {
    "incident_id": "inc-legacy", "title": "Historical case", "status": "closed",
    "severity": "high", "evidence_refs": ["e1"], "source_event_ids": ["e1"],
    "created_at": "2026-11-01T00:00:00Z", "created_by": "legacy-system",
}
PARENT_FILES = {
    "ingest.jsonl": [INGEST], "feed.jsonl": [FEED],
    "triage.jsonl": [TRIAGE], "incidents.jsonl": [LEGACY],
}
# Shape produced by integrations/custom-aegis.py (schema aegis.alert.v3).
ALERT = {
    "schema": "aegis.alert.v3",
    "event_id": "evt-webhook-1",
    "incident_key": "100001::host-a::198.51.100.5",
    "forwarded_at": "2026-11-21T12:00:00Z",
    "source": "wazuh",
    "manager": "wazuh-manager",
    "agent": {"name": "host-a", "id": "001", "ip": "198.51.100.5"},
    "rule": {"level": 12, "id": "100001", "description": "Brute force login",
             "groups": ["authentication"]},
    "severity": {"level": 12, "label": "critical"},
    "timestamps": {"detected": "2026-11-21T11:59:00Z"},
    "asset": {"source": {"ip": "198.51.100.5"}, "target": {"ip": "198.51.100.2"}},
    "red_team": {},
    "mitre": {"technique_ids": ["T1110"]},
    "correlation": {"key": "100001::host-a::198.51.100.5"},
    "response": {"actions": []},
    "location": "wazuh",
    "timestamp": "2026-11-21T11:59:00Z",
    "data": {"srcip": "198.51.100.5", "dstuser": "root"},
    "full_log": "failed password for root",
    "indicators": {"ip": ["198.51.100.5"]},
    "enrichment": {"ip": {"198.51.100.5": {"source": "otx"}}},
}


def _json_bytes(payload) -> bytes:
    return json.dumps(payload, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _write(path: Path, rows):
    path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows),
                    encoding="utf-8")


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class DataTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for name, rows in PARENT_FILES.items():
            _write(self.root / name, rows)
        self.reader = DataReader(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_normalize_keeps_srcip_and_falls_back_to_indicator(self):
        self.assertEqual(normalize(INGEST, "ingest.jsonl")["src_ip"], "198.51.100.5")
        self.assertEqual(normalize(FEED, "feed.jsonl")["src_ip"], "198.51.100.9")
        indicator_only = {**FEED, "data": {}}
        self.assertEqual(normalize(indicator_only, "feed.jsonl")["src_ip"], "8.8.8.8")

    def test_dedup_and_filters(self):
        events = self.reader.all_events()
        self.assertEqual({e["event_id"] for e in events}, {"e1", "e2"})
        self.assertEqual(self.reader.events(q="brute")["total"], 1)
        self.assertEqual(self.reader.events(severity="critical")["total"], 1)
        self.assertEqual(self.reader.events(host="host-b")["total"], 1)
        self.assertEqual(self.reader.events(src="198.51.100.5")["total"], 1)

    def test_event_cap_keeps_newest_rows_not_oldest(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = {
                "ingest.jsonl": [{**INGEST, "event_id": "old",
                                  "timestamp": "2026-11-20T09:00:00Z"}],
                "feed.jsonl": [{**FEED, "event_id": "mid",
                                "timestamp": "2026-11-20T10:00:00Z"},
                               {**FEED, "event_id": "new",
                                "timestamp": "2026-11-20T11:00:00Z"}],
            }
            for name, records in rows.items():
                with open(os.path.join(tmp, name), "w", encoding="utf-8") as handle:
                    handle.write("\n".join(json.dumps(r) for r in records) + "\n")
            with patch("dashboard_v2.data.MAX_EVENTS", 2):
                events = DataReader(tmp).all_events()
        self.assertEqual([e["event_id"] for e in events], ["new", "mid"])

    def test_events_reports_every_agent_in_the_window(self):
        summary = {a["agent"]: (a["count"], a["critical"], a["high"])
                   for a in self.reader.events()["agents"]}
        self.assertEqual(summary, {"host-a": (1, 1, 0), "host-b": (1, 0, 1)})
        self.assertEqual({a["agent"] for a in self.reader.overview()["agent_summary"]},
                         {"host-a", "host-b"})

    def test_overview_and_iocs_use_real_data(self):
        ov = self.reader.overview()
        self.assertEqual(ov["totals"]["events"], 2)
        self.assertEqual(ov["totals"]["critical"], 1)
        self.assertEqual(ov["totals"]["endpoints"], 2)
        ti = self.reader.threat_intel()
        self.assertIn("8.8.8.8", {i["indicator"] for i in ti["indicators"]})

    def test_monitoring_slice_and_event_categories(self):
        ov = self.reader.overview()
        high = ov["high_severity_events"]
        self.assertEqual([e["event_id"] for e in high], ["e2", "e1"])
        self.assertTrue(all(e["severity"] in ("critical", "high") for e in high))
        categories = self.reader.events()["categories"]
        self.assertEqual(categories, sorted({e["category"] for e in self.reader.all_events()}))

    def test_soar_execution_is_gated_and_fails_closed(self):
        soar = self.reader.soar()
        self.assertFalse(soar["execution_enabled"])  # no authorized socket in this fixture
        controls = soar["safety_requirements"]
        self.assertTrue(all(controls[k] for k in (
            "approval_expiration", "separate_requester_approver", "rbac_authorization",
            "target_allowlist", "input_validation", "csrf_protection", "audit_logging",
            "execution_result_verification", "rollback_verification", "safe_failure_handling")))
        self.assertFalse(controls["token_bound_approval"])  # HMAC-bound, not session-token-bound
        self.assertTrue(any("fails closed" in r for r in soar["readonly_reason"]))

    def test_unknown_store_is_rejected(self):
        with self.assertRaises(ValueError):
            self.reader._path("../../etc/passwd")


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for rel in SOURCE_FILES:
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("source " + rel + "\n", encoding="utf-8")
        self.manifest = self.root / "manifest.json"
        self.integrity = RuntimeIntegrity(root=self.root, manifest_path=self.manifest)

    def tearDown(self):
        self.tmp.cleanup()

    def test_disk_change_is_detected_and_recovered(self):
        self.integrity.write_manifest()
        self.assertTrue(self.integrity.verify()["verified"])
        self.assertTrue(self.integrity.verify()["matches_release_manifest"])
        target = self.root / SOURCE_FILES[0]
        target.write_text("tampered\n", encoding="utf-8")
        bad = self.integrity.verify()
        self.assertFalse(bad["verified"])
        self.assertFalse(bad["matches_release_manifest"])
        self.assertEqual(bad["mismatches"][0]["file"], SOURCE_FILES[0])
        target.write_text("source " + SOURCE_FILES[0] + "\n", encoding="utf-8")
        self.assertTrue(self.integrity.verify()["verified"])

    def test_scope_covers_soar_execution_modules(self):
        self.assertIn("engines/aegis_fwctl.py", SOURCE_FILES)
        self.assertIn("engines/soar.py", SOURCE_FILES)

    def test_scope_excludes_legacy_process(self):
        note = " ".join(self.integrity.verify()["limitations"])
        self.assertIn("4732", note)
        self.assertIn("8099", note)


class AuthUnitTests(unittest.TestCase):
    def test_rate_limiter_sliding_window(self):
        limiter = RateLimiter(get_limit=2, post_limit=1, window_s=60)
        self.assertTrue(limiter.allow("u", "GET"))
        self.assertTrue(limiter.allow("u", "GET"))
        self.assertFalse(limiter.allow("u", "GET"))
        self.assertTrue(limiter.allow("v", "GET"))

    def test_load_users_requires_env_credentials(self):
        keys = ("AEGIS_V2_USERS", "AEGIS_SOC_USERS", "AEGIS_V2_USER", "AEGIS_V2_PASS",
                "AEGIS_TRIAGE_USER", "AEGIS_TRIAGE_PASS")
        empty = {k: "" for k in keys}
        with patch.dict(os.environ, empty, clear=False):
            with self.assertRaises(RuntimeError):
                load_users()
        with patch.dict(os.environ, {**empty, "AEGIS_V2_USERS": json.dumps(USERS)}):
            self.assertIn("admin", load_users().users)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        for name, rows in PARENT_FILES.items():
            _write(cls.root / name, rows)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        env = {"AEGIS_V2_USERS": json.dumps(USERS)}
        for key in ("AEGIS_SOC_USERS", "AEGIS_WAZUH_API_USER", "AEGIS_WAZUH_API_PASSWORD",
                    "AEGIS_LLM_CMD", "AEGIS_LLM_KEY", "AEGIS_VT_API_KEY",
                    "VIRUSTOTAL_KEY"):
            env[key] = ""
        self.env = patch.dict(os.environ, env)
        self.env.start()
        self.service = V2SocService(self.root)
        self.service.users = load_users()
        self.reader = DataReader(self.root)
        V2Handler.service = self.service
        V2Handler.reader = self.reader
        V2Handler.integrity = RuntimeIntegrity()
        V2Handler.users = self.service.users
        V2Handler.limiter = RateLimiter()
        self.server = V2Server(("127.0.0.1", 0), V2Handler, started=time.time())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_address[1])
        self.before = {name: _digest(self.root / name) for name in PARENT_FILES}

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.env.stop()

    def _auth(self, user="admin"):
        return "Basic " + base64.b64encode(f"{user}:pw".encode()).decode()

    def _request(self, path, *, user="admin", method="GET", body=None, csrf=None):
        headers = {"Authorization": self._auth(user)}
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        else:
            data = None
        if csrf:
            headers["X-CSRF-Token"] = csrf
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"{}"), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}"), dict(exc.headers)

    def _raw(self, path, *, user="admin"):
        req = urllib.request.Request(self.base + path, headers={"Authorization": self._auth(user)})
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read(), dict(resp.headers)

    def _token(self, user="admin"):
        status, body, _ = self._request("/api/v2/session", user=user)
        self.assertEqual(status, 200)
        return body["csrf_token"]

    def test_soar_execute_route_gates_role_csrf_and_defaults_to_dry_run(self):
        import soar, uuid
        store = soar.Store(str(self.root / "icmp-soar.db"))
        try:
            incident = "inc-route-" + uuid.uuid4().hex[:8]
            store.db.execute(
                "INSERT INTO incidents (incident_id,state,severity,title,event_id,data,created_at,updated_at)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (incident, "detected", "high", "lab", incident, "{}", 1.0, 1.0))
            store.db.commit()
            row = store.request_action(
                incident_id=incident, action="block_ip_host", target="203.0.113.77",
                params={"ttl_s": 3600}, evidence_ids=[incident], proposed_by="analyst1")
            aid = row["action_id"]
            store.approve(aid, approver="admin2")
        finally:
            store.db.close()
        status, body, _ = self._request(
            "/api/v2/soar/execute", user="analyst", method="POST",
            csrf=self._token("analyst"), body={"action_id": aid})
        self.assertEqual(status, 403, body)
        status, body, _ = self._request(
            "/api/v2/soar/execute", method="POST", body={"action_id": aid})
        self.assertEqual(status, 403, body)
        status, body, _ = self._request(
            "/api/v2/soar/execute", method="POST", csrf=self._token("admin"),
            body={"action_id": aid})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["dry_run"])
        self.assertEqual(body["result"]["status"], "dry_run", body)

    def test_unauthenticated_request_is_challenged(self):
        req = urllib.request.Request(self.base + "/api/v2/overview")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 401)
        self.assertIn("WWW-Authenticate", ctx.exception.headers)

    def test_bootstrap_contains_suggested_and_capabilities(self):
        status, body, _ = self._request("/api/v2/bootstrap")
        self.assertEqual(status, 200)
        self.assertTrue(body["suggested"])
        self.assertTrue(body["session"]["csrf_token"])
        self.assertFalse(body["capabilities"]["soar_execution"])
        self.assertFalse(body["capabilities"]["threat_intel_live_lookups"])
        self.assertEqual(body["bind"], "127.0.0.1:8100")

    def test_wazuh_status_is_labelled_stored_jsonl_without_credentials(self):
        status, body, _ = self._request("/api/v2/wazuh/status")
        self.assertEqual(status, 200)
        self.assertFalse(body["live"])
        self.assertEqual(body["source"], "stored-jsonl-only")
        self.assertIsNone(body["last_successful_sync"])
        _, boot, _ = self._request("/api/v2/bootstrap")
        self.assertEqual(boot["telemetry_source"]["kind"], "stored-jsonl")
        self.assertFalse(boot["telemetry_source"]["live"])
        self.assertEqual(boot["wazuh"]["source"], "stored-jsonl-only")

    def test_live_wazuh_success_is_cached_and_never_leaks_secrets(self):
        class FakeClient:
            def status(self, *, include_alerts=False):
                return {"configured": True, "authenticated": True, "source": "wazuh-api",
                        "url": "https://wazuh.invalid:55000", "user": "admin",
                        "password": "unit-test-only-secret", "agents_online": 1}

        with patch("dashboard_v2.app.WazuhClient.from_env", return_value=FakeClient()):
            _, first, _ = self._request("/api/v2/wazuh/status")
            _, second, _ = self._request("/api/v2/wazuh/status")
        self.assertTrue(first["live"])
        self.assertEqual(first["source"], "wazuh-api")
        self.assertFalse(second["live"])
        self.assertEqual(second["source"], "wazuh-api-cached")
        self.assertEqual(second["last_successful_sync"], first["checked_at"])
        blob = json.dumps(second)
        self.assertNotIn("unit-test-only-secret", blob)
        self.assertNotIn('"user"', blob)

    def test_csrf_required_for_writes(self):
        status, body, _ = self._request("/api/v2/chat", method="POST",
                                        body={"question": "brute force"})
        self.assertEqual(status, 403)
        self.assertIn("CSRF", body["error"])
        token = self._token()
        status, body, _ = self._request("/api/v2/chat", method="POST",
                                        body={"question": "brute force"}, csrf=token)
        self.assertEqual(status, 200)
        self.assertIn(body["mode"], ("ai", "evidence-only"))
        self.assertIsInstance(body["references"], list)
        self.assertEqual(body["question"], "brute force")

    def test_rbac_blocks_viewer_writes_but_allows_chat(self):
        token = self._token("viewer")
        status, _, _ = self._request("/api/v2/incidents", user="viewer", method="POST",
                                     body={"event_ids": ["e1"]}, csrf=token)
        self.assertEqual(status, 403)
        token = self._token("viewer")
        status, body, _ = self._request("/api/v2/chat", user="viewer", method="POST",
                                        body={"question": "show incidents"}, csrf=token)
        self.assertEqual(status, 200)
        self.assertEqual(body["language"], "en")

    def test_chat_route_cannot_construct_or_invoke_gemini(self):
        token = self._token()
        sentinel = "PRODUCTION-EVIDENCE-SENTINEL"
        event = dict(INGEST, event_id="e-gemini-sentinel", full_log=sentinel)
        v2_ingest = self.root / "v2" / "ingest.jsonl"
        previous = v2_ingest.read_bytes() if v2_ingest.exists() else None
        self.addCleanup(lambda: (v2_ingest.write_bytes(previous) if previous is not None
                                 else v2_ingest.unlink(missing_ok=True)))
        _write(v2_ingest, [event])
        live_env = {"AEGIS_LLM_PROVIDER": "gemini",
                    "AEGIS_LLM_MODEL": "gemini-3.5-flash",
                    "GEMINI_API_KEY": "synthetic-key-only"}
        real_create_connection = socket.create_connection
        real_urlopen = urllib.request.urlopen

        def local_urlopen(request, *args, **kwargs):
            target = getattr(request, "full_url", str(request))
            if "127.0.0.1" in target or "localhost" in target:
                return real_urlopen(request, *args, **kwargs)
            raise AssertionError("external transport blocked")

        def local_only(address, *args, **kwargs):
            host = address[0] if isinstance(address, tuple) else "127.0.0.1"
            if str(host) in ("127.0.0.1", "localhost", "::1"):
                return real_create_connection(address, *args, **kwargs)
            raise AssertionError("external socket blocked")

        blockers = (
            patch.dict(os.environ, live_env, clear=False),
            patch("soc_chatbot.from_env", side_effect=AssertionError("V2 built a live provider")),
            patch.object(ai_provider, "from_env",
                         side_effect=AssertionError("V2 built a live provider")),
            patch.object(GeminiProvider, "__init__",
                         side_effect=AssertionError("V2 built GeminiProvider")),
            patch.object(GeminiProvider, "complete",
                         side_effect=AssertionError("V2 invoked GeminiProvider")),
            patch("http.client.HTTPSConnection", MagicMock()),
            patch("urllib.request.urlopen", side_effect=local_urlopen),
            patch("socket.create_connection", side_effect=local_only),
        )
        started = [blocker.start() for blocker in blockers]
        for blocker in blockers:
            self.addCleanup(blocker.stop)
        live_service = V2SocService(self.root, allow_live=True)
        self.assertIsInstance(live_service.copilot.provider.inner, ChatOfflineProvider)
        status, body, _ = self._request("/api/v2/chat", method="POST",
                                        body={"question": "show sentinel"}, csrf=token)
        self.assertEqual(status, 200)
        self.assertEqual(body["provider"], "offline")
        self.assertNotEqual(body["provider_status"], "success")
        for mock in started[1:6]:
            self.assertEqual(mock.call_count, 0)

    def test_arabic_question_is_labelled_and_grounded(self):
        token = self._token()
        status, body, _ = self._request("/api/v2/chat", method="POST",
                                        body={"question": "أظهر الحوادث"}, csrf=token)
        self.assertEqual(status, 200)
        self.assertEqual(body["language"], "ar")

    def test_dashboard_stays_responsive_while_ai_provider_blocks(self):
        token = self._token()
        started = threading.Event()
        release = threading.Event()

        class SlowProvider:
            provider = "slow"
            model = "slow-1"

            def complete(self, system, user, *, timeout_s=None):
                started.set()
                release.wait(3)
                return ProviderResult("slow answer", self.provider, self.model, 3000)

        self.service.copilot.provider.inner = SlowProvider()
        chat = {}

        def ask():
            chat["response"] = self._request("/api/v2/chat", method="POST",
                                             body={"question": "brute force"}, csrf=token)

        worker = threading.Thread(target=ask, daemon=True)
        worker.start()
        try:
            self.assertTrue(started.wait(2), "chat never reached the provider")
            begin = time.monotonic()
            status, health, _ = self._request("/healthz")
            status2, overview, _ = self._request("/api/v2/overview")
            elapsed = time.monotonic() - begin
            self.assertEqual(status, 200)
            self.assertTrue(health["ok"])
            self.assertEqual(status2, 200)
            self.assertIn("totals", overview)
            self.assertLess(elapsed, 1.0)
        finally:
            release.set()
            worker.join(timeout=5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(chat["response"][0], 200)

    def test_incidents_include_read_only_legacy(self):
        status, body, _ = self._request("/api/v2/incidents")
        self.assertEqual(status, 200)
        legacy = next(i for i in body if i["incident_id"] == "inc-legacy")
        self.assertTrue(legacy["read_only"])
        status, detail, _ = self._request("/api/v2/incidents/inc-legacy")
        self.assertEqual(status, 200)
        self.assertEqual(detail["title"], "Historical case")

    def test_report_route_backfills_soc_l1_fields(self):
        import soc_integration as si
        self.service.store.append(si.INCIDENT_FILE, {
            "incident_id": "inc-route-report",
            "timeline": [{"event_id": "e1", "ts": "2026-11-20T10:00:00Z",
                          "src_ip": "198.51.100.5", "src_port": 4444,
                          "dst_ip": "198.51.100.2", "dst_port": 443,
                          "description": "Brute force login", "severity": "critical"}],
        })
        self.service.store.append(si.REPORT_FILE, {
            "report_id": "rep-route-1", "incident_id": "inc-route-report",
            "evidence_refs": ["e1"], "created_by": "ai:v2-l1",
            "version": 1, "status": "pending_l2", "body": "body",
        })
        status, body, _ = self._request("/api/v2/reports/rep-route-1")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["source_fields"]["src_ip"], "198.51.100.5")
        self.assertEqual(body["source_fields"]["src_port"], "4444")
        self.assertEqual(body["source_fields"]["dst_port"], "443")
        self.assertEqual(body["source_fields"]["reason"], "Brute force login")
        status, body, _ = self._request("/api/v2/reports/missing")
        self.assertEqual(status, 404, body)

    def test_health_settings_and_security_headers(self):
        status, health, headers = self._request("/api/v2/health")
        self.assertEqual(status, 200)
        self.assertFalse(health["soar"]["execution_enabled"])
        self.assertIn("V2 source", health["integrity"]["scope"])
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))
        status, settings, _ = self._request("/api/v2/settings")
        self.assertEqual(status, 200)
        self.assertNotIn("pw", json.dumps(settings))
        self.assertTrue(all(isinstance(v, bool) for v in settings["config_presence"].values()))

    def test_static_assets_and_root(self):
        for path in ("/", "/static/v2.css", "/static/v2.js"):
            status, body, headers = self._raw(path)
            self.assertEqual(status, 200, path)
            self.assertTrue(body, path)
            self.assertIn("charset=utf-8", headers.get("Content-Type", ""), path)

    def test_parent_stores_are_never_written(self):
        token = self._token()
        self._request("/api/v2/chat", method="POST", body={"question": "brute force"}, csrf=token)
        self._request("/api/v2/incidents")
        self._request("/api/v2/analytics")
        for name, digest in self.before.items():
            self.assertEqual(_digest(self.root / name), digest, name)
        self.assertFalse((self.root / "chat-conversations.jsonl").exists())
        self.assertTrue((self.root / "v2" / "chat-conversations.jsonl").exists())


class SecretLoaderTests(unittest.TestCase):
    """Only the exact AEGIS_WEBHOOK_SECRET assignment is ever read."""

    def _root(self, lines):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        conf = root / "conf"
        conf.mkdir()
        if lines is not None:
            (conf / "vars.env").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return root

    def _secret(self, root, env_value=""):
        from dashboard_v2 import app as app_module
        env = {"AEGIS_WEBHOOK_SECRET": env_value,
               "AEGIS_TEST_UNRELATED_SECRET_9F3A": "must-not-load"}
        with patch.dict(os.environ, env, clear=False), \
                patch.object(app_module, "ROOT", root):
            value = app_module._webhook_secret()
        self.assertIsNone(os.environ.get("AEGIS_TEST_UNRELATED_SECRET_9F3A") or None)
        return value

    def test_process_environment_wins_over_file(self):
        root = self._root(['AEGIS_WEBHOOK_SECRET="file-secret-123"'])
        self.assertEqual(self._secret(root, "env-secret-456"), "env-secret-456")

    def test_file_quotes_and_other_variables_ignored(self):
        double = self._root(['OTHER_SECRET="noise"',
                             'AEGIS_WEBHOOK_SECRET="file-secret-123"'])
        self.assertEqual(self._secret(double), "file-secret-123")
        single = self._root(["Wazuh_API_PASSWORD=noise",
                             "AEGIS_WEBHOOK_SECRET='file-secret-123'"])
        self.assertEqual(self._secret(single), "file-secret-123")

    def test_empty_and_malformed_values_rejected(self):
        for lines in (["AEGIS_WEBHOOK_SECRET="], ["AEGIS_WEBHOOK_SECRET='"],
                      ['AEGIS_WEBHOOK_SECRET="unterminated'], []):
            with self.subTest(lines=lines):
                self.assertEqual(self._secret(self._root(lines)), "")

    def test_missing_file_returns_empty(self):
        self.assertEqual(self._secret(self._root(None)), "")


class WebhookTests(unittest.TestCase):
    SECRET = "unit-test-webhook-secret"
    ROUTE = "/api/v2/integrations/wazuh"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        for name, rows in PARENT_FILES.items():
            _write(cls.root / name, rows)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        env = {"AEGIS_V2_USERS": json.dumps(USERS),
               "AEGIS_WEBHOOK_SECRET": self.SECRET}
        for key in ("AEGIS_SOC_USERS", "AEGIS_WAZUH_API_USER", "AEGIS_WAZUH_API_PASSWORD",
                    "AEGIS_LLM_CMD", "AEGIS_LLM_KEY", "AEGIS_VT_API_KEY", "VIRUSTOTAL_KEY"):
            env[key] = ""
        self.env = patch.dict(os.environ, env, clear=False)
        self.env.start()
        self.service = V2SocService(self.root)
        self.service.users = load_users()
        self.ingest_path = self.root / "v2" / "ingest.jsonl"
        if self.ingest_path.exists():
            self.ingest_path.unlink()
        V2Handler.service = self.service
        V2Handler.reader = DataReader(self.root)
        V2Handler.integrity = RuntimeIntegrity()
        V2Handler.users = self.service.users
        V2Handler.limiter = RateLimiter()
        self.server = V2Server(("127.0.0.1", 0), V2Handler, started=time.time())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_address[1])
        self.before = {name: _digest(self.root / name) for name in PARENT_FILES}

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.env.stop()

    _OMIT = object()

    def _post_webhook(self, raw, *, secret=None, signature=_OMIT):
        secret = self.SECRET if secret is None else secret
        headers = {"Content-Type": "application/json"}
        if signature is self._OMIT:
            signature = "sha256=" + hmac.new(
                secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
        if signature is not None:
            headers["X-Aegis-Signature"] = signature
        req = urllib.request.Request(self.base + self.ROUTE, data=raw,
                                     headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    # -- authentication -------------------------------------------------------
    def test_valid_signature_accepted_without_basic_auth_or_csrf(self):
        status, body = self._post_webhook(_json_bytes(ALERT))
        self.assertEqual(status, 200)
        self.assertEqual(body, {"status": "accepted", "event_id": ALERT["event_id"]})

    def test_signature_failures_return_401(self):
        raw = _json_bytes(ALERT)
        cases = (("missing", {"signature": None}),
                 ("malformed", {"signature": "deadbeef"}),
                 ("short-hex", {"signature": "sha256=abc"}),
                 ("wrong-digest", {"signature": "sha256=" + "0" * 64}),
                 ("wrong-secret", {"secret": "not-the-secret"}))
        for name, kwargs in cases:
            with self.subTest(name=name):
                status, body = self._post_webhook(raw, **kwargs)
                self.assertEqual(status, 401, name)
                self.assertEqual(body, {"error": "unauthorized"})
        self.assertFalse(self.ingest_path.exists())

    # -- payload validation ---------------------------------------------------
    def test_invalid_bodies_and_payloads_return_400(self):
        def nested():
            value = {"x": 1}
            for _ in range(20):
                value = {"x": value}
            return value

        cases = (("invalid-json", b"{not json"),
                 ("non-object", b"[1,2,3]"),
                 ("wrong-schema", _json_bytes({**ALERT, "schema": "other"})),
                 ("wrong-source", _json_bytes({**ALERT, "source": "suricata"})),
                 ("missing-event-id", _json_bytes(
                     {k: v for k, v in ALERT.items() if k != "event_id"})),
                 ("empty-event-id", _json_bytes({**ALERT, "event_id": "   "})),
                 ("wrong-field-type", _json_bytes({**ALERT, "indicators": ["x"]})),
                 ("deep-nesting", _json_bytes({**ALERT, "data": nested()})))
        for name, raw in cases:
            with self.subTest(name=name):
                status, body = self._post_webhook(raw)
                self.assertEqual(status, 400, name)
                self.assertNotIn(self.SECRET, json.dumps(body))
        self.assertFalse(self.ingest_path.exists())

    def test_oversized_and_empty_bodies_rejected(self):
        self.assertEqual(self._post_webhook(b"x" * (65536 + 1))[0], 413)
        self.assertEqual(self._post_webhook(b"")[0], 400)
        self.assertFalse(self.ingest_path.exists())

    # -- storage / dedup ------------------------------------------------------
    def test_original_payload_fields_preserved(self):
        status, _ = self._post_webhook(_json_bytes(ALERT))
        self.assertEqual(status, 200)
        stored = _rows(self.ingest_path)[0]
        self.assertEqual(stored, ALERT)
        for key in ("agent", "rule", "severity", "asset", "data", "full_log",
                    "mitre", "indicators", "enrichment", "timestamps",
                    "correlation", "response"):
            self.assertIn(key, stored)

    def test_duplicate_event_id_appended_once(self):
        raw = _json_bytes(ALERT)
        first = self._post_webhook(raw)
        second = self._post_webhook(raw)
        self.assertEqual(first[1]["status"], "accepted")
        self.assertEqual(second[1]["status"], "duplicate")
        self.assertEqual(len(_rows(self.ingest_path)), 1)

    def test_concurrent_duplicates_create_one_record(self):
        raw = _json_bytes(ALERT)
        results, errors = [], []

        def submit():
            try:
                results.append(self._post_webhook(raw))
            except Exception as exc:  # pragma: no cover - diagnostic only
                errors.append(exc)

        threads = [threading.Thread(target=submit) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
        self.assertFalse(errors, errors)
        self.assertEqual(len(results), 8)
        self.assertEqual(sum(1 for _, b in results if b["status"] == "accepted"), 1)
        self.assertEqual(len(_rows(self.ingest_path)), 1)

    # -- DataReader / evidence ------------------------------------------------
    def test_v2_event_in_reader_details_and_evidence(self):
        status, _ = self._post_webhook(_json_bytes(ALERT))
        self.assertEqual(status, 200)
        reader = DataReader(self.root)
        self.assertTrue(any(e["event_id"] == ALERT["event_id"]
                            and e["store"] == "v2/ingest.jsonl"
                            for e in reader.all_events()))
        detail = reader.event(ALERT["event_id"])
        self.assertIsNotNone(detail)
        self.assertEqual(detail["raw"], ALERT)
        evidence = self.service.gather_evidence([ALERT["event_id"]])
        self.assertTrue(any(e["source"] == "v2/ingest.jsonl" for e in evidence))

    def test_parent_store_wins_for_duplicate_event_id(self):
        status, _ = self._post_webhook(_json_bytes({**ALERT, "event_id": "e1"}))
        self.assertEqual(status, 200)
        reader = DataReader(self.root)
        events = {e["event_id"]: e for e in reader.all_events()}
        self.assertEqual(events["e1"]["store"], "ingest.jsonl")
        self.assertEqual(reader.event("e1")["raw"], INGEST)

    def test_v2_ingest_status_is_reported_separately(self):
        health = DataReader(self.root).data_health()
        self.assertIn("v2_ingest", health)
        self.assertFalse(health["v2_ingest"]["available"])
        self._post_webhook(_json_bytes(ALERT))
        self.assertTrue(DataReader(self.root).data_health()["v2_ingest"]["available"])

    # -- security regressions -------------------------------------------------
    def test_secret_never_appears_in_responses(self):
        status, body = self._post_webhook(_json_bytes(ALERT))
        self.assertEqual(status, 200)
        self.assertNotIn(self.SECRET, json.dumps(body))
        auth = "Basic " + base64.b64encode(b"admin:pw").decode()
        for path in ("/api/v2/health", "/api/v2/settings", "/api/v2/bootstrap",
                     "/api/v2/wazuh/status"):
            req = urllib.request.Request(self.base + path, headers={"Authorization": auth})
            with urllib.request.urlopen(req, timeout=10) as resp:
                self.assertNotIn(self.SECRET, resp.read().decode("utf-8", "replace"))
        status, body = self._post_webhook(_json_bytes(ALERT),
                                          signature="sha256=" + "0" * 64)
        self.assertEqual(status, 401)
        self.assertNotIn(self.SECRET, json.dumps(body))

    def test_browser_post_still_requires_csrf(self):
        auth = "Basic " + base64.b64encode(b"admin:pw").decode()
        req = urllib.request.Request(
            self.base + "/api/v2/chat",
            data=json.dumps({"question": "brute force"}).encode(),
            headers={"Authorization": auth, "Content-Type": "application/json"},
            method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(ctx.exception.code, 403)

    def test_only_exact_webhook_path_skips_browser_auth(self):
        auth = "Basic " + base64.b64encode(b"admin:pw").decode()
        for path in (self.ROUTE + "/", self.ROUTE + "/extra",
                     "/api/v2/integrations/wazuh2"):
            req = urllib.request.Request(
                self.base + path, data=json.dumps({"question": "x"}).encode(),
                headers={"Authorization": auth, "Content-Type": "application/json"},
                method="POST")
            with self.subTest(path=path):
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=10)
                self.assertEqual(ctx.exception.code, 403)

    def test_parent_stores_unchanged_after_webhook(self):
        self._post_webhook(_json_bytes(ALERT))
        for name, digest in self.before.items():
            self.assertEqual(_digest(self.root / name), digest, name)


class ThreatIntelRouteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        for name, rows in PARENT_FILES.items():
            _write(cls.root / name, rows)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        env = {"AEGIS_V2_USERS": json.dumps(USERS), "AEGIS_VT_API_KEY": "",
               "VIRUSTOTAL_KEY": ""}
        for key in ("AEGIS_SOC_USERS", "AEGIS_WAZUH_API_USER", "AEGIS_WAZUH_API_PASSWORD"):
            env[key] = ""
        self.env = patch.dict(os.environ, env)
        self.env.start()
        self.service = V2SocService(self.root)
        self.service.users = load_users()
        V2Handler.service = self.service
        V2Handler.reader = DataReader(self.root)
        V2Handler.integrity = RuntimeIntegrity()
        V2Handler.users = self.service.users
        V2Handler.limiter = RateLimiter()
        self.server = V2Server(("127.0.0.1", 0), V2Handler, started=time.time())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = "http://127.0.0.1:" + str(self.server.server_address[1])

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.env.stop()

    def _auth(self):
        return "Basic " + base64.b64encode(b"admin:pw").decode()

    def _post(self, body, csrf=None):
        headers = {"Authorization": self._auth(), "Content-Type": "application/json"}
        if csrf:
            headers["X-CSRF-Token"] = csrf
        req = urllib.request.Request(
            self.base + "/api/v2/threat-intel/lookup", data=json.dumps(body).encode(),
            headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")

    def test_lookup_requires_csrf(self):
        status, body = self._post({"indicator": "8.8.8.8"})
        self.assertEqual(status, 403)
        self.assertIn("CSRF", body["error"])

    def test_lookup_reports_not_configured_without_key(self):
        token = self.service.sessions.issue("admin")
        status, body = self._post({"indicator": "8.8.8.8"}, token)
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "not_configured")
        self.assertEqual(body["source"], "virustotal")
        self.assertNotIn("apikey", str(body).lower())

    def test_lookup_indicator_is_required(self):
        token = self.service.sessions.issue("admin")
        status, body = self._post({}, token)
        self.assertEqual(status, 400)
        self.assertIn("indicator", body["error"])

    def test_lookup_with_key_returns_readonly_result(self):
        token = self.service.sessions.issue("admin")
        deferred = patch.dict(os.environ, {"AEGIS_VT_API_KEY": "unit-test-key"})
        deferred.start()
        self.addCleanup(deferred.stop)
        expected = {"indicator": "example.com", "type": "domain", "status": "success",
                    "verdict": "no_detection", "source": "virustotal", "cached": False}
        client = type("FakeVT", (), {"lookup": lambda self, value: expected})()
        with patch("dashboard_v2.app.vt.VTClient.from_env", return_value=client):
            status, body = self._post({"indicator": "example.com"}, token)
        self.assertEqual(status, 200)
        self.assertEqual(body, expected)


class DataIntegrityTests(unittest.TestCase):
    def test_all_supported_incident_statuses_are_bucketed(self):
        from dashboard_v2.data import incident_buckets
        rows = [{"status": s} for s in ("open", "in_review", "escalated", "approved",
                                        "rejected", "closed", "unknown-x")]
        buckets = incident_buckets(rows)
        self.assertEqual(buckets["active"], 3)
        self.assertEqual(buckets["resolved"], 3)
        self.assertEqual(buckets["unclassified"], 1)
        self.assertEqual(sum(v for k, v in buckets.items() if k != "total"), buckets["total"])

    def test_overview_and_analytics_share_verdict_scan(self):
        from dashboard_v2.data import VERDICT_SCAN_LIMIT
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name, rows in PARENT_FILES.items():
            _write(root / name, rows)
        reader = DataReader(str(root))
        overview = reader.overview([])
        analytics = reader.analytics()
        self.assertEqual(dict(overview["verdict_distribution"]),
                         dict(analytics["verdicts"]))
        self.assertEqual(overview["verdict_scan"]["limit"], VERDICT_SCAN_LIMIT)
        self.assertEqual(analytics["verdict_scan"]["limit"], VERDICT_SCAN_LIMIT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
