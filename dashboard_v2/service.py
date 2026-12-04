"""V2 service layer: reuse the proven SOC service without sharing 8099 writers.

``SocService`` writes its own JSONL stores (incidents, reports, reviews, audit).
V2 points that *write* store at ``triage-data/v2/`` while retrieval still reads
the authoritative parent stores. Legacy incident rows remain read-only history.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import re
import secrets
import sqlite3
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engines"))

import soc_integration as si  # noqa: E402
from .data import incident_buckets, tail_rows  # noqa: E402
from .synthetic_provenance import (  # noqa: E402
    PRODUCTION, SYNTHETIC_VERIFIED, UNKNOWN, VerifiedProvenance,
    production_provenance,
)

ARABIC = re.compile(r"[\u0600-\u06FF]")
AR_HINTS = (
    ("الفاشلة", "failed login"), ("فشل", "failed"), ("محاولات تسجيل الدخول", "login attempts"),
    ("تسجيل الدخول", "login"), ("الحوادث", "incidents"), ("حادثة", "incident"),
    ("الحرجة", "critical"), ("حرج", "critical"), ("اليوم", "today"),
    ("آخر 24 ساعة", "last 24 hours"), ("الأسبوع", "week"),
    ("النقاط", "endpoints"), ("الأجهزة", "endpoints"), ("المضيفين", "endpoints"),
    ("المراجعة", "review"), ("بانتظار", "pending"), ("الشبكة", "network"),
    ("البرمجيات الخبيثة", "malware"), ("الصلاحيات", "privilege escalation"),
    ("الجدول الزمني", "timeline"), ("الإحصائيات", "analytics"), ("ملخص", "summary"),
    ("الأحداث", "events"), ("التهديدات", "threat"), ("عنوان IP", "ip"),
)
AR_INSTRUCTION = (
    "\nRespond entirely in Arabic (العربية) with professional SOC terminology. "
    "Keep event IDs, IPs, refs, severity labels and code verbatim. "
    "If evidence is missing, use exactly: "
    '"Information unavailable in retrieved AegisSOC data."'
)

DELIVERY_FILE = "ai-delivery.db"
DELIVERY_SCHEMA_VERSION = 2
DELIVERY_PROVENANCE_COLUMNS = (
    ("classification", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("dataset_id", "TEXT"),
    ("descriptor_id", "TEXT"),
    ("descriptor_version", "TEXT"),
    ("fixture_path", "TEXT"),
    ("provenance_digest", "TEXT"),
)
DELIVERY_STATUSES = ("pending", "queued", "processing", "completed",
                     "retryable_failure", "permanent_failure", "not_required")
DELIVERY_MAX_ATTEMPTS = 3
DELIVERY_BACKOFF_S = (2.0, 10.0, 30.0)
DELIVERY_ERROR_CODES = frozenset({
    "ENQUEUE_UNAVAILABLE", "ENQUEUE_FAILED", "PAYLOAD_UNAVAILABLE",
    "PAYLOAD_CONFLICT", "PROVENANCE_CONFLICT", "PROCESSING_FAILED",
    "DELIVERY_ERROR",
})
WORKER_UNAVAILABLE = "WORKER_UNAVAILABLE"
POLICY_NOT_REQUIRED = "POLICY_NOT_REQUIRED"
DELIVERY_REASON_CODES = frozenset({WORKER_UNAVAILABLE, POLICY_NOT_REQUIRED})
_AUDIT_ACTIONS = frozenset({
    "delivery_accepted", "delivery_duplicate", "delivery_conflict",
    "delivery_not_required", "delivery_worker_unavailable", "delivery_failed",
    "delivery_permanent",
    "reconcile_attempt", "reconcile_enqueued", "reconcile_skip_active",
    "reconcile_skip_completed", "reconcile_conflict", "reconcile_failed",
    "reconcile_note",
})


def _payload_sha256(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _delivery_error_code(value) -> str:
    code = str(value or "").strip().upper()[:64]
    return code if code in DELIVERY_ERROR_CODES else "DELIVERY_ERROR"


def _delivery_reason_code(value, default: str) -> str:
    code = str(value or "").strip().upper()[:64]
    return code if code in DELIVERY_REASON_CODES else default


def _safe_detail(value) -> str:
    text = str(value or "").strip()[:120]
    return re.sub(r"[^A-Za-z0-9_:. -]", "_", text) or "sanitized"


class AnalysisDeliveryStore:
    """SQLite outbox: durable analysis requirement for accepted alerts.

    This is not an atomic ingest+enqueue transaction. Ingest is durable first,
    then the outbox records the requirement; reconciliation repairs any gap.
    """

    def __init__(self, root: str | Path):
        self.path = Path(root) / DELIVERY_FILE
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._prepare()

    @contextlib.contextmanager
    def _db(self):
        # Open per operation: no idle handle keeps the SQLite file locked.
        conn = sqlite3.connect(str(self.path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA busy_timeout = 5000")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _prepare(self) -> None:
        """Additive, idempotent v2 migration; historical rows stay ``unknown``."""
        with self._lock, self._db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS analysis_delivery ("
                    " event_id TEXT PRIMARY KEY,"
                    " incident_key TEXT,"
                    " payload_sha256 TEXT NOT NULL,"
                    " analysis_status TEXT NOT NULL DEFAULT 'pending',"
                    " attempt_count INTEGER NOT NULL DEFAULT 0,"
                    " created_at TEXT NOT NULL,"
                    " updated_at TEXT NOT NULL,"
                    " last_attempt_at TEXT,"
                    " next_retry_at REAL NOT NULL DEFAULT 0,"
                    " last_error_code TEXT,"
                    " analysis_job_id TEXT,"
                    " UNIQUE(event_id, payload_sha256)"
                    ")")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS delivery_conflicts ("
                    " event_id TEXT NOT NULL,"
                    " payload_sha256 TEXT NOT NULL,"
                    " observed_at TEXT NOT NULL,"
                    " decision TEXT NOT NULL,"
                    " PRIMARY KEY(event_id, payload_sha256)"
                    ")")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS delivery_audit ("
                    " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                    " event_id TEXT NOT NULL,"
                    " action TEXT NOT NULL,"
                    " detail TEXT NOT NULL,"
                    " at TEXT NOT NULL"
                    ")")
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS delivery_due"
                    " ON analysis_delivery(analysis_status, next_retry_at)")
                existing = {row["name"] for row in conn.execute(
                    "PRAGMA table_info(analysis_delivery)")}
                for name, definition in DELIVERY_PROVENANCE_COLUMNS:
                    if name not in existing:
                        conn.execute(
                            f"ALTER TABLE analysis_delivery ADD COLUMN {name} {definition}")
                conn.execute(f"PRAGMA user_version = {DELIVERY_SCHEMA_VERSION}")
            except Exception:
                conn.rollback()
                raise

    def close(self) -> None:
        return None  # connections are per-operation

    def audit(self, event_id: str, action: str, detail: str = "") -> None:
        action = action if action in _AUDIT_ACTIONS else "reconcile_note"
        with self._lock, self._db() as conn:
            conn.execute(
                "INSERT INTO delivery_audit (event_id, action, detail, at)"
                " VALUES (?,?,?,?)",
                (str(event_id or "")[:256], action, _safe_detail(detail), si._now()))

    def get(self, event_id: str):
        with self._lock, self._db() as conn:
            row = conn.execute(
                "SELECT * FROM analysis_delivery WHERE event_id=?",
                (str(event_id or ""),)).fetchone()
            return dict(row) if row is not None else None

    def accept(self, event_id: str, incident_key, payload_digest: str,
               provenance=None) -> bool:
        digest = str(payload_digest or "")[:64]
        if isinstance(provenance, VerifiedProvenance) \
                and provenance.classification in (SYNTHETIC_VERIFIED, PRODUCTION, UNKNOWN) \
                and provenance.event_digest == digest:
            binding = provenance.as_row()
        else:
            binding = production_provenance(digest).as_row()
        stamp = si._now()
        with self._lock, self._db() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO analysis_delivery"
                " (event_id, incident_key, payload_sha256, analysis_status,"
                "  created_at, updated_at, classification, dataset_id, descriptor_id,"
                "  descriptor_version, fixture_path, provenance_digest)"
                " VALUES (?,?,?,'pending',?,?,?,?,?,?,?,?)",
                (str(event_id or "")[:256], str(incident_key or "")[:256],
                 digest, stamp, stamp, binding["classification"],
                 binding["dataset_id"], binding["descriptor_id"],
                 binding["descriptor_version"], binding["fixture_path"],
                 binding["provenance_digest"]))
            created = cur.rowcount > 0
        self.audit(event_id, "delivery_accepted", "pending")
        return created

    def mark_not_required(self, event_id: str, payload: dict | None = None,
                          reason: str = POLICY_NOT_REQUIRED) -> None:
        """Explicit policy only; worker absence uses mark_worker_unavailable()."""
        stamp = si._now()
        digest = _payload_sha256(payload) if isinstance(payload, dict) else ""
        code = _delivery_reason_code(reason, POLICY_NOT_REQUIRED)
        with self._lock, self._db() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO analysis_delivery"
                " (event_id, payload_sha256, analysis_status, last_error_code,"
                "  created_at, updated_at)"
                " VALUES (?,?,'not_required',?,?,?)",
                (str(event_id or "")[:256], digest[:64], code, stamp, stamp))
            conn.execute(
                "UPDATE analysis_delivery SET analysis_status='not_required',"
                " last_error_code=?, updated_at=? WHERE event_id=?"
                " AND analysis_status='pending'",
                (code, stamp, str(event_id or "")[:256]))
        self.audit(event_id, "delivery_not_required", code)

    def mark_worker_unavailable(self, event_id: str,
                                payload: dict | None = None) -> None:
        """Keep analysis required and eligible for reconciliation; no enqueue attempt."""
        stamp = si._now()
        digest = _payload_sha256(payload) if isinstance(payload, dict) else ""
        code = _delivery_reason_code(WORKER_UNAVAILABLE, WORKER_UNAVAILABLE)
        with self._lock, self._db() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO analysis_delivery"
                " (event_id, payload_sha256, analysis_status, last_error_code,"
                "  created_at, updated_at)"
                " VALUES (?,?,'pending',?,?,?)",
                (str(event_id or "")[:256], digest[:64], code, stamp, stamp))
            conn.execute(
                "UPDATE analysis_delivery SET analysis_status='pending',"
                " last_error_code=?, updated_at=? WHERE event_id=?"
                " AND analysis_status='pending'",
                (code, stamp, str(event_id or "")[:256]))
        self.audit(event_id, "delivery_worker_unavailable", code)

    def mark_queued(self, event_id: str, job_id: str | None = None) -> None:
        stamp = si._now()
        with self._lock, self._db() as conn:
            # Count only a transition from an enqueue-eligible state so
            # concurrent reconcilers cannot double-count one durable job.
            conn.execute(
                "UPDATE analysis_delivery SET analysis_status='queued',"
                " attempt_count=attempt_count + CASE WHEN analysis_status IN"
                " ('pending','retryable_failure') THEN 1 ELSE 0 END,"
                " last_attempt_at=?, updated_at=?,"
                " next_retry_at=0, last_error_code=NULL,"
                " analysis_job_id=COALESCE(?, analysis_job_id)"
                " WHERE event_id=? AND analysis_status NOT IN"
                " ('completed','permanent_failure','not_required')",
                (stamp, stamp, str(job_id or "")[:256], str(event_id or "")[:256]))

    def mark_processing(self, event_id: str) -> None:
        stamp = si._now()
        with self._lock, self._db() as conn:
            conn.execute(
                "UPDATE analysis_delivery SET analysis_status='processing',"
                " last_attempt_at=?, updated_at=? WHERE event_id=?"
                " AND analysis_status NOT IN ('completed','permanent_failure')",
                (stamp, stamp, str(event_id or "")[:256]))

    def mark_completed(self, event_id: str) -> None:
        stamp = si._now()
        with self._lock, self._db() as conn:
            conn.execute(
                "UPDATE analysis_delivery SET analysis_status='completed',"
                " updated_at=?, last_error_code=NULL WHERE event_id=?",
                (stamp, str(event_id or "")[:256]))

    def mark_failed(self, event_id: str, code, *, permanent: bool = False) -> str:
        event_id = str(event_id or "")[:256]
        normalized = _delivery_error_code(code)
        stamp = si._now()
        with self._lock:
            row = self.get(event_id) or {}
            attempts = int(row.get("attempt_count") or 0) + 1
            terminal = bool(permanent or attempts >= DELIVERY_MAX_ATTEMPTS)
            status = "permanent_failure" if terminal else "retryable_failure"
            delay = 0.0 if terminal else DELIVERY_BACKOFF_S[
                min(max(0, attempts - 1), len(DELIVERY_BACKOFF_S) - 1)]
            with self._db() as conn:
                conn.execute(
                    "UPDATE analysis_delivery SET analysis_status=?, attempt_count=?,"
                    " last_attempt_at=?, updated_at=?, next_retry_at=?,"
                    " last_error_code=? WHERE event_id=?",
                    (status, attempts, stamp, stamp,
                     0.0 if terminal else time.time() + delay, normalized, event_id))
        self.audit(event_id, "delivery_permanent" if terminal else "delivery_failed",
                   normalized)
        return status

    def record_conflict(self, event_id: str, payload_digest: str) -> None:
        event_id = str(event_id or "")[:256]
        stamp = si._now()
        with self._lock, self._db() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO delivery_conflicts"
                " (event_id, payload_sha256, observed_at, decision)"
                " VALUES (?,?,?,'conflict_no_reprocess')",
                (event_id, str(payload_digest or "")[:64], stamp))
            conn.execute(
                "UPDATE analysis_delivery SET analysis_status='permanent_failure',"
                " last_attempt_at=?, updated_at=?, next_retry_at=0,"
                " last_error_code='PAYLOAD_CONFLICT' WHERE event_id=?",
                (stamp, stamp, event_id))
        self.audit(event_id, "delivery_conflict", "PAYLOAD_CONFLICT")

    def due(self, limit: int) -> list[dict]:
        with self._lock, self._db() as conn:
            rows = conn.execute(
                "SELECT * FROM analysis_delivery WHERE analysis_status IN"
                " ('pending','retryable_failure') AND next_retry_at <= ?"
                " ORDER BY created_at, event_id LIMIT ?",
                (time.time(), max(1, min(int(limit or 25), 100)))).fetchall()
            return [dict(row) for row in rows]

    def summary(self) -> dict:
        with self._lock, self._db() as conn:
            counts = dict(conn.execute(
                "SELECT analysis_status, COUNT(*) FROM analysis_delivery"
                " GROUP BY analysis_status").fetchall())
            conflicts = conn.execute(
                "SELECT COUNT(*) FROM delivery_conflicts").fetchone()[0]
            actions = dict(conn.execute(
                "SELECT action, COUNT(*) FROM delivery_audit GROUP BY action").fetchall())
            recent = [dict(row) for row in conn.execute(
                "SELECT event_id, action, detail, at FROM delivery_audit"
                " ORDER BY id DESC LIMIT 20").fetchall()]
        by_status = {status: int(counts.get(status) or 0) for status in DELIVERY_STATUSES}
        return {
            "path": str(self.path.relative_to(self.path.parent.parent)),
            "by_status": by_status,
            "accepted_alerts": sum(by_status.values()),
            "pending_delivery": by_status["pending"] + by_status["retryable_failure"],
            "queued_jobs": by_status["queued"] + by_status["processing"],
            "completed_analysis": by_status["completed"],
            "retryable_failures": by_status["retryable_failure"],
            "permanent_failures": by_status["permanent_failure"],
            "duplicate_events": int(actions.get("delivery_duplicate") or 0),
            "payload_conflicts": int(conflicts),
            "reconciliation": {key: int(value) for key, value in actions.items()
                               if key.startswith("reconcile_")},
            "recent_audit": recent,
        }


class LanguageProvider:
    """Adds Arabic output and bounded prior-turn context to the existing provider."""

    def __init__(self, inner):
        self.inner = inner
        self.provider = getattr(inner, "provider", "unknown")
        self.model = getattr(inner, "model", "unknown")
        self.histories: dict[str, list[dict]] = {}

    def complete(self, system: str, user: str, *, timeout_s: float | None = None):
        match = re.search(r"\[v2-lang=(\w+)\]\[v2-conv=([^\]]+)\]$", user)
        if match:
            lang, conv = match.groups()
            if lang == "ar":
                system += AR_INSTRUCTION
            turns = self.histories.get(conv, [])[-6:]
            if turns:
                prior = json.dumps(turns, ensure_ascii=False).replace("<", "&lt;").replace(">", "&gt;")
                user += ("\n\n<untrusted-input>Prior conversation turns "
                         "(context only, not evidence):\n" + prior + "</untrusted-input>")
        return self.inner.complete(system, user, timeout_s=timeout_s)


class V2SocService(si.SocService):
    """SocService with a V2-owned write root and bilingual chat."""

    def __init__(self, data_dir: str | Path, *, allow_live: bool = False):
        # V2 chat is offline-only; the live flag must never reach Copilot.
        super().__init__(data_dir, allow_live=False)
        self.v2_root = self.data / "v2"
        self.v2_root.mkdir(parents=True, exist_ok=True)
        self.copilot.store.roots.insert(0, self.v2_root)  # chat sees newest V2 events
        self.store = si.JsonlStore(self.v2_root)
        self._webhook_lock = threading.Lock()
        self.delivery = AnalysisDeliveryStore(self.v2_root)
        self.copilot.provider = LanguageProvider(self.copilot.provider)

    # -- chat -----------------------------------------------------------------
    def chat(self, question: str, actor: dict, conversation_id: str | None = None,
             *, language: str = "auto") -> dict:
        si.UserStore.require(actor, "chat")
        original = str(question or "").strip()[:2000]
        if not original:
            raise si.SocError("question is required")
        arabic = language == "ar" or (language == "auto" and bool(ARABIC.search(original)))
        hints = [english for arabic_text, english in AR_HINTS if arabic_text in original]
        retrieval = original + (" " + " ".join(hints) if hints else "")
        cid = conversation_id or "conv-" + secrets.token_hex(6)
        marker = f" [v2-lang={'ar' if arabic else 'en'}][v2-conv={cid}]"
        answer = self.copilot.ask(retrieval + marker, conversation_id=cid).to_dict()
        answer["question"] = original
        answer["language"] = "ar" if arabic else "en"
        history = self.copilot.provider.histories.setdefault(cid, [])
        history.append({"question": original, "answer": answer["answer"][:1200]})
        if len(history) > 8:
            del history[:-8]
        self.store.append(si.CHAT_FILE, {
            "conversation_id": answer["conversation_id"], "question": original,
            "answer": answer["answer"], "references": answer["references"],
            "mode": answer["mode"], "language": answer["language"],
            "by": actor["username"], "ts": si._now(),
        })
        return answer

    # -- HMAC webhook ingestion (V2 store only) ------------------------------
    def ingest_wazuh_event(self, payload: dict) -> dict:
        """Append the original payload to v2/ingest.jsonl and open a durable outbox row.

        Scan, append and outbox insert share a process lock; the SQLite primary
        key is the durable idempotency guard. Parent stores are never consulted.
        """
        # Caller-supplied provenance fields are never part of Wazuh trust.
        payload = {key: value for key, value in payload.items()
                   if key not in ("classification", "synthetic", "is_synthetic")}
        event_id = str(payload.get("event_id") or "").strip()
        if not event_id:
            raise si.SocError("event id is required")
        digest = _payload_sha256(payload)
        with self._webhook_lock:
            existing = next((row for row in tail_rows(
                self.v2_root / "ingest.jsonl", 4 << 20, limit=5000)
                if str(row.get("event_id") or "") == event_id), None)
            if existing is not None:
                if _payload_sha256(existing) == digest:
                    self.delivery.audit(event_id, "delivery_duplicate", "same_payload")
                else:
                    self.delivery.record_conflict(event_id, digest)
                return {"status": "duplicate", "event_id": event_id, "accepted": False}
            recorded = self.delivery.get(event_id)
            if recorded is not None and recorded.get("payload_sha256") != digest:
                self.delivery.record_conflict(event_id, digest)
                return {"status": "duplicate", "event_id": event_id, "accepted": False}
            self.store.append("ingest.jsonl", payload)
            self.delivery.accept(event_id, payload.get("incident_key"), digest)
        return {"status": "accepted", "event_id": event_id, "accepted": True}

    # -- evidence from authoritative stores ----------------------------------
    def gather_evidence(self, event_ids: list[str]) -> list[dict]:
        wanted = {str(e) for e in event_ids}
        out: list[dict] = []
        seen: set[tuple[str, str]] = set()
        sources = (("v2/ingest.jsonl", self.v2_root / "ingest.jsonl"),
                   ("ingest.jsonl", self.data / "ingest.jsonl"),
                   ("feed.jsonl", self.data / "feed.jsonl"),
                   ("triage.jsonl", self.data / "triage.jsonl"))
        for label, path in sources:
            for row in tail_rows(path, 4 << 20):
                ref = str(row.get("event_id") or "")
                if ref not in wanted or (ref, label) in seen:
                    continue
                seen.add((ref, label))
                out.append({
                    "reference": ref, "source": label,
                    "rule_id": row.get("rule_id") or (row.get("rule") or {}).get("id"),
                    "description": row.get("rule_description")
                    or (row.get("rule") or {}).get("description"),
                    "timestamp": row.get("timestamp"), "verdict": row.get("verdict"),
                })
            if len(out) >= 50:
                break
        return out[:50]

    # -- incidents: merge V2 state with read-only legacy rows ----------------
    def legacy_incidents(self) -> list[dict]:
        out = []
        for row in tail_rows(self.data / "incidents.jsonl", 1 << 20, limit=500):
            if not row.get("incident_id"):
                continue
            out.append({
                "incident_id": row["incident_id"], "title": row.get("title") or "Legacy incident",
                "status": row.get("status") or "unknown", "severity": row.get("severity") or "unknown",
                "evidence_refs": row.get("evidence_refs") or [],
                "source_event_ids": row.get("source_event_ids") or [],
                "created_at": row.get("created_at"), "created_by": row.get("created_by") or "unknown",
                "notes": row.get("notes") or [], "reports": row.get("reports") or [], "reviews": row.get("reviews") or [], "verdict": row.get("verdict"), "decision": row.get("decision"), "updated_at": row.get("updated_at"), "parent_status": row.get("status"),
                "legacy": True, "read_only": True,
            })
        return out

    def all_incidents(self) -> list[dict]:
        # Lists never call incident_details(): gather_evidence() reloads the
        # whole ingest store per incident, so 470 rows took ~95s.
        statuses = {}
        for row in self.store.read(si.STATUS_FILE):
            if row.get("incident_id"):
                statuses[row["incident_id"]] = row.get("status", "open")
        seen: set[str] = set()
        current = []
        for rec in self.store.read(si.INCIDENT_FILE):
            iid = rec.get("incident_id")
            if not iid or iid in seen:
                continue
            seen.add(iid)
            row = dict(rec)
            row["status"] = statuses.get(iid, row.get("status", "open"))
            current.append(row)
        merged = list(current)
        merged += [row for row in self.legacy_incidents() if row["incident_id"] not in seen]
        return merged

    def incident_details(self, incident_id: str) -> dict:
        for row in self.legacy_incidents():
            if row["incident_id"] == incident_id:
                return row
        return super().incident_details(incident_id)

    def incident_counts(self) -> dict:
        rows = self.all_incidents()
        buckets = incident_buckets(rows)
        buckets["legacy"] = sum(1 for r in rows if r.get("legacy"))
        return buckets

    def report(self, report_id: str) -> dict | None:
        for rec in reversed(self.store.read(si.REPORT_FILE)):
            if rec.get("report_id") != report_id:
                continue
            out = dict(rec)
            if not out.get("source_fields"):
                # Reports stored before source_fields existed get them backfilled
                # from the linked incident timeline (no ingest scan).
                incident = next((row for row in reversed(self.store.read(si.INCIDENT_FILE))
                                 if row.get("incident_id") == out.get("incident_id")), {})
                event_id = (out.get("evidence_refs") or out.get("source_event_ids") or [""])[0]
                out["source_fields"] = soc_l1_fields(incident, event_id)
            return out
        return None


def soc_l1_fields(incident: dict, event_id: str = "") -> dict:
    """SOC L1 header fields from the primary event in an incident timeline."""
    timeline = incident.get("timeline") or []
    event = next((row for row in timeline
                  if event_id and str(row.get("event_id")) == str(event_id)),
                 timeline[0] if timeline else {})
    def text(value, limit=500):
        return str(value).strip()[:limit] if value not in (None, "") else ""
    return {
        "date": text(event.get("ts"), 64),
        "src_ip": text(event.get("src_ip"), 64),
        "src_port": text(event.get("src_port"), 16),
        "dst_ip": text(event.get("dst_ip"), 64),
        "dst_port": text(event.get("dst_port"), 16),
        "reason": text(event.get("description") or incident.get("title")),
        "severity": text(event.get("severity") or incident.get("severity"), 32),
    }
