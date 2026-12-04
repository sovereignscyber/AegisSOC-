"""Bounded, offline L2 investigation workflow for Dashboard V2.

This module is additive: it writes only V2-owned JSONL files, never mutates an
incident/report, never calls a provider and never executes a response action.
Human identity comes from the authenticated actor passed by V2 HTTP routes;
request-body identity is never read here.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "engines") not in sys.path:
    sys.path.insert(0, str(ROOT / "engines"))

import soc_integration as si  # noqa: E402

from .data import tail_rows  # noqa: E402

STATES = ("new", "l1_completed", "l2_pending", "l2_in_progress",
          "awaiting_evidence", "l2_completed", "escalated", "closed")
TRANSITIONS = {
    "new": ("l1_completed",),
    "l1_completed": ("l2_pending",),
    "l2_pending": ("l2_in_progress", "awaiting_evidence", "l2_completed"),
    "l2_in_progress": ("awaiting_evidence", "l2_completed", "escalated", "closed"),
    "awaiting_evidence": ("l2_in_progress", "l2_completed", "escalated", "closed"),
    "l2_completed": ("escalated", "closed"),
    "escalated": ("closed",),
    "closed": (),
}
DECISIONS = ("accept_ai", "reject_ai", "request_additional_investigation",
             "escalate", "false_positive", "confirmed_incident", "close")
DECISION_ACTIONS = {
    "accept_ai": "approve", "reject_ai": "reject",
    "request_additional_investigation": "request_investigation",
    "escalate": "escalate", "false_positive": "reject",
    "confirmed_incident": "approve", "close": "escalate",
}
DECISION_TRANSITIONS = {
    "accept_ai": {"l2_pending": "l2_in_progress"},
    "reject_ai": {"l2_pending": "l2_in_progress"},
    "request_additional_investigation": {
        "l2_pending": "awaiting_evidence", "l2_in_progress": "awaiting_evidence"},
    "escalate": {
        "l2_in_progress": "escalated", "awaiting_evidence": "escalated",
        "l2_completed": "escalated"},
    "false_positive": {
        "l2_pending": "l2_completed", "l2_in_progress": "l2_completed",
        "awaiting_evidence": "l2_completed"},
    "confirmed_incident": {
        "l2_pending": "l2_completed", "l2_in_progress": "l2_completed",
        "awaiting_evidence": "l2_completed"},
    "close": {"l2_in_progress": "closed", "awaiting_evidence": "closed",
              "l2_completed": "closed", "escalated": "closed"},
}
CLASSIFICATIONS = ("True Positive", "False Positive", "Needs Review", "Inconclusive")
HYPOTHESIS_STATUSES = ("supported", "plausible", "weakened", "rejected", "unresolved")
EVIDENCE_TYPES = ("host_telemetry", "identity_telemetry", "network_telemetry",
                  "raw_alert", "configuration", "authorization_record", "other")
PRIORITIES = ("high", "medium", "low")
INVESTIGATION_FILE = "l2-investigations.jsonl"
AUDIT_FILE = "l2-audit.jsonl"
MAX_SNAPSHOTS = 1000
MAX_AUDIT = 500
SYSTEM_ACTOR = {"username": "v2-l2-service", "role": "system", "actor_type": "system"}

_SIGNALS = {
    "benign_admin": ("admin", "maintenance", "authorized change", "sudo", "approved"),
    "scanner": ("scan", "nmap", "recon", "fuzzer", "crawler"),
    "pentest": ("pentest", "penetration test", "red team", "red_team", "authorized test"),
    "normal_software": ("software update", "package", "cron", "service start", "backup job"),
    "misconfigured_rule": ("false positive", "misconfigured", "rule tuning", "tuning"),
    "malicious": ("malicious", "credential dump", "c2", "beacon", "lateral movement",
                  "exfiltration", "reverse shell"),
}
_HYPOTHESIS_SPECS = (
    ("H1", "Benign administrative activity", "benign_admin",
     "Approved administrative work could explain the detection.",
     ("authorization record", "change ticket", "administrator session telemetry")),
    ("H2", "Automated scanner or crawler", "scanner",
     "A security scanner or crawler could produce these events.",
     ("scanner identity", "scan schedule", "source ownership")),
    ("H3", "Authorized penetration test", "pentest",
     "An authorized test could explain offensive-looking activity.",
     ("signed authorization", "test window", "red-team scope")),
    ("H4", "Normal software behaviour", "normal_software",
     "A routine software or service action could explain the detection.",
     ("software inventory", "change log", "process lineage")),
    ("H5", "Misconfigured detection rule", "misconfigured_rule",
     "A rule or tuning error could explain the alert.",
     ("rule logic", "tuning history", "raw event payload")),
    ("H6", "Malicious activity", "malicious",
     "Hostile activity remains one explanation to test, not the default.",
     ("host telemetry", "identity telemetry", "network telemetry")),
)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _digest(value) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _text(value, limit: int = 300) -> str:
    if value is None or isinstance(value, (dict, list, tuple)):
        return ""
    return str(value).strip()[:limit]


def _unique(values, limit: int = 50, item_limit: int = 300) -> list[str]:
    out: list[str] = []
    for value in values or []:
        text = _text(value, item_limit)
        if text and text not in out:
            out.append(text)
        if len(out) >= limit:
            break
    return out


def _actor_type(actor: dict) -> str:
    return "human" if _text(actor.get("actor_type")) != "system" else "system"


def _validate_actor(actor: dict, action: str) -> None:
    if not isinstance(actor, dict) or not _text(actor.get("username")) \
            or not _text(actor.get("role")):
        raise si.AuthorizationError("authenticated analyst identity is required")
    si.UserStore.require(actor, action)


def _analysis_version(incident: dict) -> str:
    reports = incident.get("reports") if isinstance(incident.get("reports"), list) else []
    analysis_id = _text(incident.get("analysis_id"), 128)
    if not analysis_id:
        analysis_id = next((_text(r.get("source_analysis") or r.get("analysis_id"), 128)
                            for r in reports if isinstance(r, dict)), "")
    version = next((_text(r.get("version"), 32) for r in reports
                    if isinstance(r, dict) and r.get("version")), "")
    return analysis_id + ("@v" + version if version else "") if analysis_id else "unknown"


def _evidence_ids(incident: dict, evidence: list[dict]) -> list[str]:
    refs = _unique(incident.get("evidence_refs") or incident.get("source_event_ids") or [])
    refs += _unique(e.get("reference") for e in evidence if isinstance(e, dict))
    return _unique(refs, limit=100, item_limit=256)


def build_hypotheses(incident: dict, evidence: list[dict]) -> list[dict]:
    """Six competing explanations; evidence IDs are only attached on keyword matches."""
    refs = _evidence_ids(incident, evidence)
    buckets = {key: [] for key in _SIGNALS}
    for row in evidence:
        if not isinstance(row, dict):
            continue
        ref = _text(row.get("reference"), 256)
        if not ref:
            continue
        blob = " ".join(_text(row.get(key), 500) for key in
                        ("description", "rule_id", "verdict", "source")).lower()
        for key, words in _SIGNALS.items():
            if any(word in blob for word in words):
                buckets[key].append(ref)
    ranked = []
    for hid, title, key, note, missing in _HYPOTHESIS_SPECS:
        support = sorted(set(buckets[key]))
        opposing = sorted({ref for other, ids in buckets.items()
                           if other != key for ref in ids})
        if not support:
            status, rationale = "unresolved", (
                note + " No stored evidence ID currently supports it; listed only to be "
                "tested, not asserted.")
        elif opposing and len(opposing) >= len(support):
            status, rationale = "weakened", (
                note + " Stored evidence also points toward competing explanations; "
                "no qualitative dominance is claimed.")
        elif len(support) > 1 and not opposing:
            status, rationale = "supported", (
                note + " Multiple stored evidence IDs are consistent with it; correlation "
                "is not causality.")
        else:
            status, rationale = "plausible", (
                note + " At least one stored evidence ID is consistent with it; material "
                "uncertainty remains.")
        ranked.append({
            "hypothesis_id": hid, "title": title, "status": status,
            "supporting_evidence_ids": support,
            "contradicting_evidence_ids": opposing,
            "missing_evidence": list(missing),
            "confidence_rationale": rationale,
            "causal_claim": False, "probability_claim": False,
        })
    order = {name: index for index, name in enumerate(HYPOTHESIS_STATUSES)}
    ranked.sort(key=lambda row: (order[row["status"]], row["hypothesis_id"]))
    for index, row in enumerate(ranked, 1):
        row["rank"] = index
    return ranked


def _evidence_categories(incident: dict, evidence: list[dict]) -> list[dict]:
    grouped: dict[str, list[str]] = {}
    for row in evidence:
        if isinstance(row, dict) and row.get("reference"):
            grouped.setdefault(_text(row.get("source"), 64) or "unknown", []).append(
                _text(row["reference"], 256))
    known = {ref for refs in grouped.values() for ref in refs}
    unretrieved = [ref for ref in _evidence_ids(incident, evidence) if ref not in known]
    if unretrieved:
        grouped["referenced_not_retrieved"] = unretrieved
    return [{"category": key, "evidence_ids": _unique(refs, limit=100, item_limit=256),
             "count": len(_unique(refs, limit=100, item_limit=256))}
            for key, refs in sorted(grouped.items())]


def _timeline(incident: dict) -> list[dict]:
    rows = incident.get("timeline") if isinstance(incident.get("timeline"), list) else []
    out = []
    for row in rows[:16]:
        if not isinstance(row, dict):
            continue
        relation = row.get("relationship") if isinstance(row.get("relationship"), dict) else {}
        out.append({
            "event_id": _text(row.get("event_id"), 256),
            "timestamp_utc": _text(row.get("timestamp_utc") or row.get("ts"), 64),
            "timestamp_source": _text(relation.get("timestamp_source")
                                      or row.get("timestamp_source"), 64) or "unknown",
            "relationship_kind": _text(relation.get("kind"), 64) or "unknown",
            "relationship_rationale": _text(relation.get("confidence_rationale")
                                            or relation.get("reason"), 400),
            "observed_offset_s": row.get("offset_s"),
            "causal_claim": bool(relation.get("causal", False)),
            "payload_sha256": _text((row.get("provenance") or {}).get("payload_sha256"), 64),
        })
    return out


def _semantics_note(incident: dict) -> str:
    notes = []
    if incident.get("legacy") or incident.get("read_only"):
        notes.append("legacy record: no L2 mutation is allowed")
    identity = _text(incident.get("incident_identity_status"), 128)
    if identity == "source_grouping_only_not_confirmed":
        notes.append("source grouping key is a grouping label, not incident identity or "
                     "causal evidence")
    elif identity:
        notes.append("identity status " + identity + " preserved as stored")
    if not identity:
        notes.append("P1.1 identity semantics unavailable; compatibility aliases are not "
                     "reinterpreted as validated")
    aliases = [key for key in ("confirmed_relationships", "suspected_relationships")
               if incident.get(key)]
    if aliases:
        notes.append("legacy relationship aliases present (" + ", ".join(aliases)
                     + "): shown as stored, not revalidated")
    notes.append("timeline order is observed, not causal")
    return "; ".join(notes)


def _classification(state: str, decision: str, previous: str = "Needs Review") -> str:
    if decision == "false_positive":
        return "False Positive"
    if decision == "confirmed_incident":
        return "True Positive"
    if state == "closed":
        return previous if previous in ("True Positive", "False Positive") else "Inconclusive"
    return "Needs Review"


def render_report(snapshot: dict) -> str:
    """Nine required sections, with no calibrated probability or response claim."""
    inc = snapshot["incident_id"]
    state = snapshot["state"]
    decisions = snapshot.get("decisions") or []
    requests = snapshot.get("evidence_requests") or []
    last = decisions[-1] if decisions else {}
    lines = [
        f"# L2 Investigation Report — {inc}",
        f"Investigation: {snapshot['investigation_id']} | version {snapshot['version']} | "
        f"state {state} | analysis {snapshot.get('analysis_version', 'unknown')}",
        "",
        "## 1. Executive Summary",
        f"Classification: {snapshot.get('classification', 'Needs Review')}. The L2 state is "
        f"{state}; the latest human decision is {_text(last.get('decision'), 64) or 'none'}. "
        "Findings are evidence-backed and advisory. No calibrated probability is asserted, "
        "no incident identity or causality is inferred from a source grouping key, and no "
        "operational response was executed.",
        "",
        "## 2. Classification",
        f"{snapshot.get('classification', 'Needs Review')} — qualitative disposition only; "
        "not a model probability or an approval to act.",
        "",
        "## 3. Ranked hypotheses",
    ]
    for row in snapshot.get("hypotheses") or []:
        lines.append(
            f"{row['rank']}. {row['hypothesis_id']} {row['title']} — {row['status']}\n"
            f"   Supporting evidence IDs: {', '.join(row['supporting_evidence_ids']) or 'none'}\n"
            f"   Contradicting evidence IDs: {', '.join(row['contradicting_evidence_ids']) or 'none'}\n"
            f"   Missing evidence: {', '.join(row['missing_evidence']) or 'none'}\n"
            f"   Rationale: {row['confidence_rationale']}")
    lines += ["", "## 4. Evidence categories"]
    for row in snapshot.get("evidence_categories") or []:
        lines.append(f"- {row['category']} ({row['count']}): "
                     f"{', '.join(row['evidence_ids']) or 'none'}")
    if not snapshot.get("evidence_categories"):
        lines.append("- No stored evidence categories were available.")
    lines += ["", "## 5. P1.1 timeline (observed order)"]
    for row in snapshot.get("timeline") or []:
        lines.append(f"- {row['timestamp_utc'] or 'no timestamp'} {row['event_id'] or 'unknown'}: "
                     f"relationship {row['relationship_kind']} "
                     f"(timestamp source {row['timestamp_source']}); "
                     f"{row['relationship_rationale'] or 'no rationale stored'}")
    if not snapshot.get("timeline"):
        lines.append("- No P1.1 timeline rows were stored for this incident.")
    lines += [
        "", "## 6. Scope",
        "Evidence IDs: " + (", ".join(snapshot.get("evidence_refs") or []) or "none"),
        "Semantics: " + snapshot.get("semantics_note", "unknown"),
        "Only stored AegisSOC JSONL records were read. No external retrieval, endpoint "
        "command, firewall change, process termination, account disablement, SOAR execution "
        "or historical migration was performed.",
        "",
        "## 7. Completed actions (local investigation only)",
    ]
    for row in decisions:
        lines.append(f"- {row['ts']} {row['decision']} by {row['analyst']} "
                     f"({row['previous_state']} → {row['new_state']}): {row['rationale']}")
    for row in requests:
        suffix = "fulfilled by " + row["evidence_ref"] if row.get("evidence_ref") else "open"
        lines.append(f"- {row['created_at']} evidence request {row['request_id']} "
                     f"({row['priority']}, {row['type']}): {suffix}")
    if not decisions and not requests:
        lines.append("- No human decision or evidence request has been recorded yet.")
    lines += ["", "## 8. Prioritized advisory next steps"]
    order = {"high": 0, "medium": 1, "low": 2}
    for row in sorted((r for r in requests if r.get("status") == "open"),
                      key=lambda r: (order.get(r.get("priority"), 9), r["created_at"])):
        lines.append(f"- [{row['priority']}] {row['type']}: {row['expected_value'] or row['reason']}")
    lines += [
        "- Validate competing explanations against stored host, identity and network telemetry.",
        "- Keep all response proposals advisory and human-approved; execute nothing from this report.",
        "", "## 9. Decision / disposition",
        f"State: {state} | Classification: {snapshot.get('classification', 'Needs Review')} | "
        f"Human decision: {_text(last.get('decision'), 64) or 'none'}",
        f"Rationale: {_text(last.get('rationale'), 1000) or 'No human rationale recorded.'}",
        "AI assessment is advisory only. AI identities cannot close, approve, escalate or "
        "execute any action.",
    ]
    return "\n".join(lines)


class L2InvestigationService:
    """Append-only snapshot + audit store with a deterministic workflow."""

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = self.root / INVESTIGATION_FILE
        self.audit_path = self.root / AUDIT_FILE
        self._lock = threading.Lock()

    @staticmethod
    def investigation_id(incident_id: str) -> str:
        return "inv-" + _digest(str(incident_id))[:16]

    def _snapshots(self) -> list[dict]:
        return [row for row in tail_rows(self.path, 8 << 20, limit=MAX_SNAPSHOTS)
                if row.get("record_type") == "l2_snapshot"]

    def _current(self, incident_id: str) -> dict | None:
        iid = self.investigation_id(str(incident_id))
        rows = [row for row in self._snapshots() if row.get("investigation_id") == iid]
        return rows[-1] if rows else None

    @staticmethod
    def _append(path: Path, rec: dict) -> None:
        raw = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
        with path.open("a", encoding="utf-8") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())

    def _audit(self, snapshot: dict, action: str, actor: dict, from_state: str,
               to_state: str, rationale: str, evidence_refs: list[str] | None = None,
               decision_id: str | None = None) -> None:
        rec = {
            "record_type": "l2_audit", "ts": _now(),
            "investigation_id": snapshot["investigation_id"],
            "incident_id": snapshot["incident_id"],
            "actor": _text(actor.get("username"), 128),
            "actor_role": _text(actor.get("role"), 64),
            "actor_type": _actor_type(actor),
            "action": action, "from_state": from_state, "to_state": to_state,
            "analysis_version": snapshot.get("analysis_version", "unknown"),
            "investigation_version": snapshot["version"],
            "evidence_refs": evidence_refs or [], "rationale": _text(rationale, 1000),
            "decision_id": decision_id,
        }
        self._append(self.audit_path, rec)

    def _commit(self, current: dict, action: str, actor: dict, to_state: str | None,
                rationale: str = "", evidence_refs: list[str] | None = None,
                decision_id: str | None = None, change=None) -> dict:
        snap = copy.deepcopy(current)
        from_state = snap["state"]
        if to_state is not None:
            if to_state not in TRANSITIONS[from_state]:
                raise si.SocError(f"invalid transition {from_state} -> {to_state}")
            snap["state"] = to_state
        snap["version"] = current["version"] + 1
        snap["updated_at"] = _now()
        if change is not None:
            change(snap)
        self._append(self.path, snap)
        self._audit(snap, action, actor, from_state, snap["state"], rationale,
                    evidence_refs, decision_id)
        return snap

    def begin(self, incident_id: str, actor: dict, incident: dict,
              evidence: list[dict] | None = None) -> dict:
        _validate_actor(actor, "incident_create")
        iid = _text(incident_id, 256)
        if not iid or not isinstance(incident, dict):
            raise si.SocError("incident context is required")
        if incident.get("legacy") or incident.get("read_only"):
            raise si.SocError("legacy incident is read-only; no L2 workflow is started")
        refs = _evidence_ids(incident, evidence or [])
        if not refs:
            raise si.SocError("at least one stored evidence reference is required")
        with self._lock:
            existing = self._current(iid)
            if existing is not None:
                return existing
            evidence = evidence or []
            created = _now()
            snap = {
                "record_type": "l2_snapshot", "schema": "aegis.l2.v1",
                "investigation_id": self.investigation_id(iid), "incident_id": iid,
                "version": 1, "state": "new", "classification": "Needs Review",
                "analysis_version": _analysis_version(incident),
                "ai_assessment": {
                    "advisory_verdict": _text(incident.get("verdict"), 64) or "unavailable",
                    "analysis_version": _analysis_version(incident),
                    "reports": _unique((r.get("report_id") for r in incident.get("reports") or []
                                        if isinstance(r, dict)), limit=10),
                },
                "evidence_refs": refs,
                "evidence": [_text(r.get("reference"), 256) for r in evidence
                             if isinstance(r, dict) and r.get("reference")][:50],
                "evidence_categories": _evidence_categories(incident, evidence),
                "timeline": _timeline(incident),
                "hypotheses": build_hypotheses(incident, evidence),
                "semantics_note": _semantics_note(incident),
                "investigation_gaps": _unique(incident.get("investigation_gaps"), limit=20),
                "decisions": [], "evidence_requests": [],
                "created_at": created, "updated_at": created,
                "started_by": _text(actor.get("username"), 128),
            }
            self._append(self.path, snap)
            self._audit(snap, "investigation_opened", actor, "new", "new",
                        "L2 investigation created from stored V2 incident context", refs)
            snap = self._commit(snap, "l1_context_recorded", SYSTEM_ACTOR, "l1_completed",
                                "L1 analysis/handoff context recorded; no acceptance implied",
                                refs)
            snap = self._commit(snap, "l2_pending", SYSTEM_ACTOR, "l2_pending",
                                "Awaiting authenticated L2 assessment", refs)
            return snap

    def decision(self, incident_id: str, decision: str, actor: dict,
                 rationale: str) -> dict:
        decision = _text(decision, 64)
        if decision not in DECISIONS:
            raise si.SocError("unsupported L2 decision")
        _validate_actor(actor, DECISION_ACTIONS[decision])
        rationale = _text(rationale, 2000)
        if len(rationale) < 5:
            raise si.SocError("decision rationale of at least 5 characters is required")
        with self._lock:
            current = self._current(incident_id)
            if current is None:
                raise si.SocError("L2 investigation has not been started")
            decision_id = "dec-" + _digest([current["incident_id"], decision,
                                            actor["username"], rationale,
                                            current["analysis_version"]])[:16]
            if any(row.get("decision_id") == decision_id for row in current["decisions"]):
                return current
            from_state = current["state"]
            to_state = DECISION_TRANSITIONS[decision].get(from_state)
            if to_state is None:
                raise si.SocError(f"{decision} is not valid from {from_state}")
            stamp = _now()
            rec = {
                "decision_id": decision_id, "incident_id": current["incident_id"],
                "decision": decision, "rationale": rationale,
                "analyst": _text(actor["username"], 128), "role": _text(actor.get("role"), 64),
                "actor_type": _actor_type(actor), "ts": stamp,
                "previous_state": from_state, "new_state": to_state,
                "analysis_version": current["analysis_version"],
                "evidence_refs": list(current["evidence_refs"]),
            }

            def change(snap: dict) -> None:
                snap["decisions"].append(rec)
                snap["classification"] = _classification(to_state, decision,
                                                         snap.get("classification", "Needs Review"))
                if decision in ("accept_ai", "reject_ai"):
                    snap["ai_assessment"]["human_disposition"] = decision
                    snap["ai_assessment"]["disposition_at"] = stamp

            return self._commit(current, "human_decision", actor, to_state, rationale,
                                rec["evidence_refs"], decision_id, change)

    def request_evidence(self, incident_id: str, actor: dict, *, type: str, reason: str,
                         related_hypothesis: str, expected_value: str,
                         priority: str) -> dict:
        _validate_actor(actor, "request_investigation")
        kind = _text(type, 64)
        if kind not in EVIDENCE_TYPES:
            raise si.SocError("unsupported evidence request type")
        reason = _text(reason, 2000)
        if len(reason) < 5:
            raise si.SocError("evidence request reason of at least 5 characters is required")
        priority = _text(priority, 32)
        if priority not in PRIORITIES:
            raise si.SocError("unsupported evidence request priority")
        with self._lock:
            current = self._current(incident_id)
            if current is None:
                raise si.SocError("L2 investigation has not been started")
            if current["state"] not in ("l2_in_progress", "awaiting_evidence"):
                raise si.SocError("evidence requests require an active L2 investigation")
            hid = _text(related_hypothesis, 32)
            if hid and hid not in {row["hypothesis_id"] for row in current["hypotheses"]}:
                raise si.SocError("related hypothesis not found")
            request_id = "er-" + _digest([current["incident_id"], kind, reason, hid,
                                          _text(expected_value, 500), priority,
                                          actor["username"]])[:16]
            existing = next((r for r in current["evidence_requests"]
                             if r["request_id"] == request_id), None)
            if existing is not None:
                return existing
            rec = {
                "request_id": request_id, "incident_id": current["incident_id"],
                "type": kind, "reason": reason, "related_hypothesis": hid or "none",
                "expected_value": _text(expected_value, 500), "priority": priority,
                "status": "open", "created_at": _now(), "resolved_at": None,
                "evidence_ref": None, "requested_by": _text(actor["username"], 128),
            }

            def change(snap: dict) -> None:
                snap["evidence_requests"].append(rec)

            to_state = "awaiting_evidence" if current["state"] != "awaiting_evidence" else None
            self._commit(current, "evidence_request_created", actor, to_state, reason,
                         current["evidence_refs"], None, change)
            return rec

    def fulfill_evidence(self, incident_id: str, request_id: str, actor: dict,
                         evidence_ref: str, rationale: str = "") -> dict:
        _validate_actor(actor, "note")
        ref = _text(evidence_ref, 256)
        if not ref:
            raise si.SocError("evidence_ref is required")
        with self._lock:
            current = self._current(incident_id)
            if current is None:
                raise si.SocError("L2 investigation has not been started")
            row = next((r for r in current["evidence_requests"]
                        if r["request_id"] == _text(request_id, 64)), None)
            if row is None:
                raise si.SocError("evidence request not found")
            if ref not in current["evidence_refs"]:
                raise si.SocError("evidence_ref must already exist in stored evidence")
            if row.get("status") == "fulfilled":
                if row.get("evidence_ref") == ref:
                    return row
                raise si.SocError("evidence request is already fulfilled with another ref")
            updated = dict(row)
            updated.update({"status": "fulfilled", "resolved_at": _now(),
                            "evidence_ref": ref, "resolution_rationale": _text(rationale, 1000)})

            def change(snap: dict) -> None:
                snap["evidence_requests"] = [updated if r["request_id"] == row["request_id"]
                                             else r for r in snap["evidence_requests"]]

            to_state = "l2_in_progress" if current["state"] == "awaiting_evidence" else None
            self._commit(current, "evidence_request_fulfilled", actor, to_state,
                         rationale or "stored evidence reference linked", [ref], None, change)
            return updated

    def get(self, incident_id: str) -> dict:
        catalog = {
            "state_catalog": list(STATES), "transition_catalog": TRANSITIONS,
            "decision_catalog": list(DECISIONS), "evidence_type_catalog": list(EVIDENCE_TYPES),
            "priority_catalog": list(PRIORITIES),
        }
        with self._lock:
            current = self._current(incident_id)
            if current is None:
                return {"status": "not_started", "incident_id": _text(incident_id, 256), **catalog}
            audit = [row for row in tail_rows(self.audit_path, 8 << 20, limit=MAX_AUDIT)
                     if row.get("incident_id") == current["incident_id"]]
            result = copy.deepcopy(current)
            result.update({
                "status": "active", "report": render_report(current),
                "audit": list(reversed(audit)),
                "allowed_decisions": sorted(
                    d for d, paths in DECISION_TRANSITIONS.items()
                    if current["state"] in paths),
                "allowed_transitions": list(TRANSITIONS[current["state"]]),
                **catalog,
            })
            return result
