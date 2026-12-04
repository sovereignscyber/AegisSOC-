#!/usr/bin/env python3
"""Additive AegisSOC integration layer: incidents, reports, human review, L2, chat.

This module is intentionally separate from the frozen dashboard and SOAR files.
It reads the existing AegisSOC JSONL stores, writes only new JSONL stores in the
same data directory, and never executes a response action.  AI identities cannot
approve or escalate: those operations require an authenticated human role.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from soc_chatbot import Copilot, Store

DATA_DIR = os.environ.get("AEGIS_SOC_DATA", "triage-data")
PBKDF2_ITERATIONS = int(os.environ.get("AEGIS_SOC_PBKDF2_ITERATIONS", "200000"))
SUGGESTED_QUESTIONS = (
    "Show me all brute-force attacks in the last 24 hours",
    "Summarize critical incidents today",
    "Which endpoints are at highest risk?",
    "Show pending reviews waiting for approval",
    "What happened with the latest incident?",
)
STATUSES = ("open", "in_review", "approved", "rejected", "escalated", "closed")
REVIEW_ACTIONS = ("approve", "reject", "request_investigation", "escalate")
ROLE_RANK = {"viewer": 0, "analyst": 1, "l2": 2, "admin": 3}
ACTION_ROLES = {
    "chat": "viewer",
    "incident_create": "analyst",
    "report_generate": "analyst",
    "report_edit": "analyst",
    "note": "analyst",
    "approve": "analyst",
    "reject": "analyst",
    "request_investigation": "analyst",
    "escalate": "l2",
    "soar_execute": "admin",
}
CHAT_FILE = "chat-conversations.jsonl"
INCIDENT_FILE = "incidents.jsonl"
STATUS_FILE = "incident-status.jsonl"
REPORT_FILE = "reports.jsonl"
NOTE_FILE = "investigation-notes.jsonl"
REVIEW_FILE = "reviews.jsonl"
ESCALATION_FILE = "l2-handoffs.jsonl"
AUDIT_FILE = "soc-audit.jsonl"


class SocError(ValueError):
    """Validation or storage failure safe to return to the UI."""


class AuthorizationError(SocError):
    """Authentication, RBAC or AI-identity refusal."""


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def hash_password(password: str, salt: bytes | None = None) -> dict:
    salt = salt or os.urandom(16)
    return {"salt": base64.b64encode(salt).decode(),
            "hash": base64.b64encode(hashlib.pbkdf2_hmac(
                "sha256", password.encode(), salt, PBKDF2_ITERATIONS)).decode()}


class UserStore:
    """PBKDF2 user store from AEGIS_SOC_USERS; dashboard Basic auth is fallback."""

    def __init__(self, users: dict[str, dict]):
        self.users = users

    @classmethod
    def from_env(cls) -> "UserStore":
        raw = os.environ.get("AEGIS_SOC_USERS", "").strip()
        if raw:
            try:
                users = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise SocError("AEGIS_SOC_USERS is not valid JSON") from exc
            if not isinstance(users, dict):
                raise SocError("AEGIS_SOC_USERS must be an object")
            return cls(users)
        user = os.environ.get("AEGIS_TRIAGE_USER", "analyst")
        password = os.environ.get("AEGIS_TRIAGE_PASS", "")
        if not password:
            return cls({})
        return cls({user: {**hash_password(password), "role": "admin"}})

    def authenticate(self, username: str, password: str) -> dict | None:
        rec = self.users.get(username)
        if not isinstance(rec, dict):
            return None
        try:
            salt = base64.b64decode(rec.get("salt", ""))
            want = base64.b64decode(rec.get("hash", ""))
        except (ValueError, TypeError):
            return None
        got = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
        if not hmac.compare_digest(got, want):
            return None
        return {"username": username, "role": rec.get("role", "analyst")}

    @staticmethod
    def require(actor: dict, action: str) -> None:
        if not actor:
            raise AuthorizationError("authentication required")
        if actor.get("role") == "ai" or str(actor.get("username", "")).startswith("ai:"):
            raise AuthorizationError("AI identities cannot perform human actions")
        needed = ACTION_ROLES.get(action)
        if needed is None or ROLE_RANK.get(actor.get("role"), -1) < ROLE_RANK[needed]:
            raise AuthorizationError(f"role {actor.get('role')!r} cannot perform {action}")


class SessionManager:
    """Per-user CSRF tokens, issued only after Basic auth succeeds."""

    def __init__(self):
        self._tokens: dict[str, str] = {}
        self._lock = threading.Lock()

    def issue(self, username: str) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._tokens[username] = token
        return token

    def validate(self, username: str, token: str) -> bool:
        with self._lock:
            want = self._tokens.get(username)
        return bool(want and token and hmac.compare_digest(want, token))


class JsonlStore:
    """Append-only JSONL with fsync. shortcut: process-local lock, one writer process."""

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        if not self.root.is_dir():
            raise SocError("data directory does not exist")
        self._lock = threading.Lock()

    def path(self, name: str) -> Path:
        if name not in {CHAT_FILE, INCIDENT_FILE, STATUS_FILE, REPORT_FILE, NOTE_FILE,
                        REVIEW_FILE, ESCALATION_FILE, AUDIT_FILE, "feed.jsonl",
                        "ingest.jsonl", "triage.jsonl", "decisions.jsonl",
                        "labels.jsonl", "manual-actions.jsonl"}:
            raise SocError("store is not allowlisted")
        return self.root / name

    def read(self, name: str) -> list[dict]:
        path = self.path(name)
        if not path.is_file():
            return []
        out = []
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(row, dict):
                    out.append(row)
        return out

    def append(self, name: str, rec: dict) -> dict:
        raw = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            with self.path(name).open("a", encoding="utf-8") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
        return rec


class SocService:
    """Use-case layer used by both the lab dashboard routes and the tests."""

    def __init__(self, data_dir: str | Path = DATA_DIR, *, allow_live: bool = False):
        self.data = Path(data_dir)
        self.store = JsonlStore(self.data)
        # Offline by default: only an explicit flag enables a provider call.
        self.copilot = Copilot(Store(self.data), allow_live=allow_live)
        self.users = UserStore.from_env()
        self.sessions = SessionManager()

    # -- chat -----------------------------------------------------------------
    def chat(self, question: str, actor: dict, conversation_id: str | None = None) -> dict:
        UserStore.require(actor, "chat")
        question = str(question or "").strip()[:2000]
        if not question:
            raise SocError("question is required")
        answer = self.copilot.ask(question, conversation_id=conversation_id).to_dict()
        self.store.append(CHAT_FILE, {
            "conversation_id": answer["conversation_id"], "question": question,
            "answer": answer["answer"], "references": answer["references"],
            "mode": answer["mode"], "by": actor["username"], "ts": _now(),
        })
        return answer

    def conversations(self, conversation_id: str | None = None) -> list[dict]:
        rows = self.store.read(CHAT_FILE)
        if conversation_id:
            rows = [r for r in rows if r.get("conversation_id") == conversation_id]
        groups: dict[str, dict] = {}
        for row in rows:
            cid = row.get("conversation_id", "")
            group = groups.setdefault(cid, {"conversation_id": cid, "messages": []})
            group["messages"].append({k: row.get(k) for k in
                                      ("question", "answer", "references", "mode", "by", "ts")})
        return list(groups.values())

    # -- incidents ------------------------------------------------------------
    def _incident(self, incident_id: str) -> dict:
        for rec in reversed(self.store.read(INCIDENT_FILE)):
            if rec.get("incident_id") == incident_id or rec.get("incident_key") == incident_id:
                return rec
        raise SocError("incident not found")

    def _status(self, incident_id: str, fallback: dict) -> str:
        status = fallback.get("status", "open")
        for row in self.store.read(STATUS_FILE):
            if row.get("incident_id") == incident_id:
                status = row.get("status", status)
        return status

    def gather_evidence(self, event_ids: list[str]) -> list[dict]:
        wanted = set(map(str, event_ids))
        out = []
        for name in ("ingest.jsonl", "feed.jsonl", "triage.jsonl"):
            for row in self.store.read(name):
                eid = str(row.get("event_id") or "")
                if eid not in wanted:
                    continue
                out.append({"reference": eid, "source": name,
                            "rule_id": row.get("rule_id") or (row.get("rule") or {}).get("id"),
                            "description": row.get("rule_description") or row.get("triage_reason"),
                            "timestamp": row.get("timestamp"), "verdict": row.get("verdict")})
        return out[:50]

    def create_incident(self, event_ids: list[str], actor: dict, *, title: str = "",
                        severity: str = "medium", description: str = "") -> dict:
        UserStore.require(actor, "incident_create")
        ids = sorted({str(e).strip() for e in event_ids if str(e).strip()})
        if not ids:
            raise SocError("at least one evidence event_id is required")
        key = hashlib.sha256("|".join(ids).encode()).hexdigest()[:16]
        for rec in self.store.read(INCIDENT_FILE):
            if rec.get("dedup_key") == key:
                return {"incident": rec, "duplicate": True}
        severity = severity if severity in ("low", "medium", "high", "critical") else "medium"
        rec = {
            "incident_id": "inc-" + key, "incident_key": "inc-" + key,
            "dedup_key": key, "source_event_ids": ids, "linked_events": ids,
            "evidence_refs": ids, "title": title[:200] or f"Incident from {len(ids)} event(s)",
            "description": description[:2000], "severity": severity, "status": "open",
            "created_by": actor["username"], "created_at": _now(), "updated_at": _now(),
        }
        self.store.append(INCIDENT_FILE, rec)
        self.audit(actor, "incident_create", rec["incident_id"], {"dedup_key": key})
        return {"incident": rec, "duplicate": False}

    def incident_details(self, incident_id: str) -> dict:
        inc = dict(self._incident(incident_id))
        inc["status"] = self._status(incident_id, inc)
        iid = inc["incident_id"]
        inc["evidence"] = self.gather_evidence(inc.get("source_event_ids", []))
        inc["reports"] = [r for r in self.store.read(REPORT_FILE) if r.get("incident_id") == iid]
        inc["notes"] = [r for r in self.store.read(NOTE_FILE) if r.get("incident_id") == iid]
        inc["reviews"] = [r for r in self.store.read(REVIEW_FILE) if r.get("incident_id") == iid]
        inc["l2_handoffs"] = [r for r in self.store.read(ESCALATION_FILE)
                              if r.get("incident_id") == iid]
        return inc

    def incidents(self) -> list[dict]:
        seen: set[str] = set()
        out = []
        for rec in self.store.read(INCIDENT_FILE):
            iid = rec.get("incident_id")
            if not iid or iid in seen:
                continue
            seen.add(iid)
            out.append(self.incident_details(iid))
        return out

    # -- reports and notes ----------------------------------------------------
    def generate_report(self, incident_id: str, actor: dict) -> dict:
        UserStore.require(actor, "report_generate")
        inc = self.incident_details(incident_id)
        evidence = inc["evidence"]
        refs = [e["reference"] for e in evidence] or inc.get("evidence_refs", [])
        lines = [
            f"# Incident Report — {inc['incident_id']}",
            f"Generated: {_now()} by {actor['username']} ({actor['role']})",
            f"Status: {inc['status']} | Severity: {inc.get('severity', 'medium')}",
            f"Title: {inc.get('title', '')}",
            "", "## Evidence-linked findings",
        ]
        lines += [f"- [{e['reference']}] {e.get('rule_id') or ''} {e.get('description') or ''} "
                  f"({e.get('timestamp') or 'no timestamp'})" for e in evidence]
        lines += ["", "## Evidence references", ", ".join(refs) or "none",
                  "", "## Analyst notes"]
        lines += [f"- {n.get('by')}: {n.get('text')}" for n in inc["notes"]] or ["- none"]
        lines += ["", "## Review history"]
        lines += [f"- {r.get('action')} by {r.get('by')} ({r.get('ts')})"
                  for r in inc["reviews"]] or ["- no human review recorded"]
        lines += ["", "Assessment: factual records only. AI output is not an approval and "
                  "no response action was executed by this service."]
        versions = [r for r in self.store.read(REPORT_FILE)
                    if r.get("incident_id") == inc["incident_id"]]
        rec = {"report_id": "rep-" + hashlib.sha256(
                   (inc["incident_id"] + "|" + str(len(versions) + 1)).encode()).hexdigest()[:16],
               "incident_id": inc["incident_id"], "version": len(versions) + 1,
               "supersedes": versions[-1]["report_id"] if versions else None,
               "body": "\n".join(lines), "evidence_refs": refs,
               "status": "draft", "created_by": actor["username"],
               "created_at": _now()}
        self.store.append(REPORT_FILE, rec)
        self.audit(actor, "report_generate", inc["incident_id"], {"report_id": rec["report_id"]})
        return rec

    def edit_report(self, report_id: str, body: str, actor: dict) -> dict:
        UserStore.require(actor, "report_edit")
        rows = self.store.read(REPORT_FILE)
        old = next((r for r in reversed(rows) if r.get("report_id") == report_id), None)
        if not old:
            raise SocError("report not found")
        versions = [r for r in rows if r.get("incident_id") == old["incident_id"]]
        rec = dict(old)
        rec.update({"report_id": "rep-" + hashlib.sha256(
                       (old["incident_id"] + "|" + str(len(versions) + 1) + "|" +
                        str(time.time_ns())).encode()).hexdigest()[:16],
                    "version": len(versions) + 1, "supersedes": old["report_id"],
                    "body": str(body or "")[:20000], "updated_by": actor["username"],
                    "updated_at": _now(), "status": "edited"})
        self.store.append(REPORT_FILE, rec)
        self.audit(actor, "report_edit", old["incident_id"], {"report_id": rec["report_id"]})
        return rec

    def add_note(self, incident_id: str, text: str, actor: dict) -> dict:
        UserStore.require(actor, "note")
        self._incident(incident_id)
        text = str(text or "").strip()
        if not text:
            raise SocError("note text is required")
        rec = {"note_id": "note-" + secrets.token_hex(6), "incident_id": incident_id,
               "text": text[:4000], "by": actor["username"], "role": actor["role"],
               "ts": _now()}
        self.store.append(NOTE_FILE, rec)
        self.audit(actor, "investigation_note", incident_id, {"note_id": rec["note_id"]})
        return rec

    # -- human review, L2 -----------------------------------------------------
    def review(self, incident_id: str, action: str, actor: dict,
               justification: str = "", report_id: str | None = None) -> dict:
        action = str(action or "")
        if action not in REVIEW_ACTIONS:
            raise SocError("unsupported review action")
        UserStore.require(actor, action)
        inc = self.incident_details(incident_id)
        iid = inc["incident_id"]
        justification = str(justification or "").strip()
        if action != "escalate" and len(justification) < 5:
            raise SocError("justification of at least 5 characters is required")
        status = {"approve": "approved", "reject": "rejected",
                  "request_investigation": "in_review", "escalate": "escalated"}[action]
        if action == "escalate" and inc["status"] not in ("approved", "in_review", "open"):
            raise SocError("only open, in-review or approved incidents can be escalated")
        rec = {"review_id": "rev-" + secrets.token_hex(6), "incident_id": iid,
               "action": action, "justification": justification[:2000],
               "report_id": report_id, "by": actor["username"], "role": actor["role"],
               "previous_status": inc["status"], "status": status, "ts": _now()}
        self.store.append(REVIEW_FILE, rec)
        self.store.append(STATUS_FILE, {"incident_id": iid, "status": status,
                                        "by": actor["username"], "ts": rec["ts"]})
        detail = {"review_id": rec["review_id"], "status": status,
                  "digest": _digest(justification)}
        if action == "escalate":
            reports = self.store.read(REPORT_FILE)
            report = next((r for r in reports if r.get("report_id") == report_id), None)
            # A superseded id must not hand off an outdated report version.
            while report:
                newer = next((r for r in reports
                              if r.get("supersedes") == report["report_id"]), None)
                if newer is None:
                    break
                report = newer
            if report is None:
                report = next((r for r in reversed(reports)
                               if r.get("incident_id") == iid), None)
            handoff = {
                "handoff_id": "l2-" + secrets.token_hex(6), "incident_id": iid,
                "status": "awaiting_l2", "from_role": actor["role"],
                "by": actor["username"], "ts": rec["ts"],
                "incident": {k: inc.get(k) for k in
                             ("incident_id", "title", "severity", "status",
                              "source_event_ids", "created_by", "created_at")},
                "evidence_refs": inc.get("evidence_refs", []),
                "evidence": inc["evidence"], "notes": inc["notes"],
                "reviews": self.store.read(REVIEW_FILE)[-50:],
                "report": ({"report_id": report["report_id"], "version": report["version"],
                            "body": report["body"]} if report else None),
                "instruction": "Human L2 review required. No automated action authorized.",
            }
            self.store.append(ESCALATION_FILE, handoff)
            detail["handoff_id"] = handoff["handoff_id"]
        self.audit(actor, "review_" + action, iid, detail)
        return {"review": rec, "status": status, "incident": self.incident_details(iid)}

    def pending_reviews(self) -> list[dict]:
        out = []
        for inc in self.incidents():
            if inc.get("status") in ("open", "in_review"):
                out.append({"incident_id": inc["incident_id"], "title": inc.get("title"),
                            "severity": inc.get("severity"), "status": inc["status"],
                            "evidence_refs": inc.get("evidence_refs", []),
                            "latest_report": next((r["report_id"] for r in reversed(inc["reports"])), None)})
        return out

    # -- audit ----------------------------------------------------------------
    def audit(self, actor: dict, action: str, target: str, detail: dict | None = None) -> dict:
        rows = self.store.read(AUDIT_FILE)
        prev = rows[-1].get("line_hash", "") if rows else "0" * 64
        rec = {"seq": len(rows) + 1, "ts": _now(), "actor": actor["username"],
               "role": actor["role"], "action": action, "target": str(target),
               "detail_digest": _digest(detail or {}), "prev_hash": prev}
        rec["line_hash"] = _digest(rec)
        return self.store.append(AUDIT_FILE, rec)

    def audit_trail(self) -> list[dict]:
        return self.store.read(AUDIT_FILE)

    def verify_audit(self) -> bool:
        prev = "0" * 64
        for seq, row in enumerate(self.audit_trail(), 1):
            if row.get("seq") != seq or row.get("prev_hash") != prev:
                return False
            line = {k: row.get(k) for k in
                    ("seq", "ts", "actor", "role", "action", "target",
                     "detail_digest", "prev_hash")}
            if _digest(line) != row.get("line_hash"):
                return False
            prev = row["line_hash"]
        return True


def basic_credentials(header: str) -> tuple[str, str] | None:
    if not header.startswith("Basic "):
        return None
    try:
        raw = base64.b64decode(header[6:]).decode()
    except (ValueError, UnicodeDecodeError):
        return None
    user, sep, password = raw.partition(":")
    return (user, password) if sep else None
