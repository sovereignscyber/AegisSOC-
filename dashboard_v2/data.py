"""Bounded, read-only access to the authoritative AegisSOC JSONL stores.

Nothing in this module writes to a store owned by the :8099 dashboard or by
the SIEM puller. Files are opened, read and closed immediately because
``feed.jsonl`` is atomically replaced on Windows.
"""
from __future__ import annotations

import collections
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

FEED_BYTES = 32 << 20
TRIAGE_BYTES = 4 << 20
MAX_EVENTS = 12000

# Same bands as integrations/custom-aegis.py severity_label().
SEVERITY_BUCKETS = ((10, "critical"), (7, "high"), (4, "medium"), (0, "low"))
# One bound for every verdict aggregation; overview and analytics must agree.
VERDICT_SCAN_LIMIT = 600
ACTIVE_STATUSES = frozenset({"open", "in_review", "new", "investigating", "escalated",
                             "pending_l2"})
RESOLVED_STATUSES = frozenset({"approved", "rejected", "resolved", "closed"})


def incident_buckets(rows: list[dict]) -> dict:
    """Canonical active/resolved split covering every supported status."""
    active = sum(1 for i in rows if i.get("status") in ACTIVE_STATUSES)
    resolved = sum(1 for i in rows if i.get("status") in RESOLVED_STATUSES)
    return {"total": len(rows), "active": active, "resolved": resolved,
            "unclassified": len(rows) - active - resolved}
CATEGORY_HINTS = (
    ("authentication", "Authentication"), ("privilege_escalation", "Privilege Escalation"),
    ("execution", "Process Execution"), ("persistence", "Persistence"),
    ("active_directory", "Active Directory"), ("malware", "Malware"),
    ("sysmon", "Endpoint"), ("web", "Web Application"), ("apache", "Web Application"),
    ("suricata", "Network IDS"), ("zeek", "Network Flow"), ("firewall", "Firewall"),
    ("dns", "DNS"), ("syscheck", "File Integrity"), ("audit", "Audit"),
)
GENERIC_GROUPS = {"local", "ossec", "sca", "attack_indicator", "validation", "pci_dss"}
NETWORK_HINTS = ("suricata", "zeek", "firewall", "network", "dns", "netdetect")
WEB_HINTS = ("web", "apache", "http", "sql_injection", "path_traversal")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_ts(value) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _ts(row: dict) -> datetime | None:
    for key in ("timestamp", "forwarded_at"):
        dt = _parse_ts(row.get(key))
        if dt:
            return dt
    stamps = row.get("timestamps") or {}
    if isinstance(stamps, dict):
        for key in ("alert_utc", "alert", "forwarded_utc"):
            dt = _parse_ts(stamps.get(key))
            if dt:
                return dt
    return None


def tail_rows(path: Path, max_bytes: int, limit: int | None = None):
    """Yield JSON objects from the tail of a JSONL file, skipping a partial line."""
    try:
        with path.open("rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            if fh.tell() > 0:
                fh.readline()
            count = 0
            for raw in fh:
                line = raw.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except (ValueError, UnicodeDecodeError):
                    continue
                if isinstance(row, dict):
                    yield row
                    count += 1
                    if limit is not None and count >= limit:
                        return
    except OSError:
        return


def _severity(level) -> str:
    try:
        value = int(level or 0)
    except (TypeError, ValueError):
        return "low"
    for bound, label in SEVERITY_BUCKETS:
        if value >= bound:
            return label
    return "low"


def _category(groups) -> str:
    groups = [str(g).lower() for g in (groups or [])]
    for hint, label in CATEGORY_HINTS:
        if hint in groups:
            return label
    for group in groups:
        if group not in GENERIC_GROUPS:
            return group.replace("_", " ").title()
    return "Other"


def agent_summary(events: list[dict]) -> list[dict]:
    """Per-endpoint counts and freshness; ``events`` is newest-first."""
    summary: dict[str, dict] = {}
    for event in events:
        rec = summary.get(event["agent"])
        if rec is None:
            rec = summary[event["agent"]] = {
                "agent": event["agent"], "agent_id": event["agent_id"],
                "count": 0, "critical": 0, "high": 0,
                "last_ts": event["ts"], "last_severity": event["severity"],
                "last_event_id": event["event_id"],
            }
        rec["count"] += 1
        if event["severity"] == "critical":
            rec["critical"] += 1
        elif event["severity"] == "high":
            rec["high"] += 1
    return sorted(summary.values(), key=lambda r: (-r["count"], r["agent"]))


def _triage_view(row: dict | None) -> dict:
    """Map a stored triage record onto the fields the event UI actually shows."""
    if not isinstance(row, dict):
        return {}
    assessment = row.get("assessment") if isinstance(row.get("assessment"), dict) else {}
    decision = str(assessment.get("ai_decision") or row.get("ai_decision")
                   or row.get("verdict") or "").strip().lower()
    if decision in ("true_positive", "true-positive"):
        decision = "tp"
    elif decision in ("false_positive", "false-positive"):
        decision = "fp"
    labels = {"tp": "True Positive", "fp": "False Positive",
              "review": "Needs Investigation"}
    confidence = assessment.get("confidence_score", row.get("confidence_score"))
    if confidence is None:
        try:
            fp_prob = float(assessment.get("fp_probability", row.get("fp_probability")))
            confidence = fp_prob if decision == "fp" else (
                1.0 - fp_prob if decision == "tp" else None)
        except (TypeError, ValueError):
            confidence = None
    reason = (assessment.get("attack_description") or row.get("reason")
              or assessment.get("explanation") or row.get("triage_reason") or "")
    return {
        "event_id": str(row.get("event_id") or ""),
        "ai_decision": decision,
        "verdict_label": assessment.get("verdict") or labels.get(decision, decision),
        "confidence": confidence,
        "triage_reason": reason,
        "engine": row.get("engine") or assessment.get("engine"),
        "model": row.get("model") or assessment.get("model"),
        "scored_at": row.get("scored_at") or assessment.get("scored_at"),
        "advisory_only": bool(assessment.get("advisory_only", True)),
        "reused": row.get("reused"),
        "raw_verdict": row.get("verdict"),
        "source": "triage.jsonl",
    }


def _first(mapping, keys):
    if not isinstance(mapping, dict):
        return None
    for key in keys:
        value = mapping.get(key)
        if value not in (None, "", [], {}):
            return value
    return None


def normalize(row: dict, source: str) -> dict:
    rule = row.get("rule") or {}
    asset = row.get("asset") or {}
    data = row.get("data") or {}
    indicators = row.get("indicators") or {}
    agent = row.get("agent") or {}
    stamp = _ts(row)
    groups = rule.get("groups") or []
    zeek_id = data.get("id") if isinstance(data.get("id"), dict) else {}
    src = (_first(data, ("srcip", "src_ip", "source_ip", "id.orig_h"))
           or _first(zeek_id, ("orig_h",))
           or (asset.get("source") or {}).get("ip")
           or (indicators.get("ip") or [None])[0])
    dst = (_first(data, ("dstip", "dst_ip", "dest_ip", "destination_ip", "id.resp_h"))
           or _first(zeek_id, ("resp_h",))
           or (asset.get("target") or {}).get("ip"))
    user = (_first(data, ("dstuser", "user", "username", "acct"))
            or _first(data.get("audit") if isinstance(data.get("audit"), dict) else {},
                      ("acct", "auid")))
    return {
        "event_id": str(row.get("event_id") or ""),
        "incident_key": row.get("incident_key"),
        "ts": stamp.isoformat() if stamp else (row.get("timestamp") or ""),
        "epoch": stamp.timestamp() if stamp else 0.0,
        "level": int(rule.get("level") or (row.get("severity") or {}).get("level") or 0),
        "severity": _severity(rule.get("level") or (row.get("severity") or {}).get("level")),
        "rule_id": str(rule.get("id") or row.get("rule_id") or ""),
        "description": str(rule.get("description") or row.get("rule_description") or "Alert"),
        "groups": groups,
        "category": _category(groups),
        "agent": str(agent.get("name") or row.get("agent") or "unknown"),
        "agent_id": str(agent.get("id") or ""),
        "agent_ip": (asset.get("agent") or {}).get("ip"),
        "src_ip": str(src) if src else None,
        "dst_ip": str(dst) if dst else None,
        "username": str(user) if user else None,
        "mitre": (row.get("mitre") or {}).get("technique_ids") or [],
        "indicators": indicators if isinstance(indicators, dict) else {},
        "enrichment": sorted((row.get("enrichment") or {}).keys()),
        "location": row.get("location"),
        "raw": row.get("full_log") or "",
        "store": source,
    }


class DataReader:
    """Real-data queries with bounded scans and no shared write handles."""

    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()

    def _path(self, name: str) -> Path:
        allowed = {"feed.jsonl", "ingest.jsonl", "triage.jsonl", "incidents.jsonl",
                   "decisions.jsonl", "manual-actions.jsonl", "soar-actions.jsonl",
                   "icmp-soar.audit.jsonl", "icmp-soar.db", "chat-conversations.jsonl"}
        if name not in allowed:
            raise ValueError("store is not allowlisted")
        return self.root / name

    def _v2_ingest_path(self) -> Path:
        """V2-owned webhook store; kept out of the parent-store allowlist."""
        return self.root / "v2" / "ingest.jsonl"

    def all_events(self) -> list[dict]:
        found: dict[str, tuple[str, dict]] = {}
        # V2 first, parent stores later so authoritative parent rows win duplicate IDs.
        paths = ((self._v2_ingest_path(), "v2/ingest.jsonl"),
                 (self._path("ingest.jsonl"), "ingest.jsonl"),
                 (self._path("feed.jsonl"), "feed.jsonl"))
        for path, name in paths:
            for row in tail_rows(path, FEED_BYTES):
                eid = str(row.get("event_id") or "")
                if not eid:
                    continue
                found[eid] = (name, row)
            if len(found) >= MAX_EVENTS:
                break
        out = [normalize(row, src) for src, row in found.values()]
        # Newest first, then bound: the window can now hold more rows than MAX_EVENTS.
        out.sort(key=lambda e: e["epoch"], reverse=True)
        return out[:MAX_EVENTS]

    def wazuh_live_alerts(self) -> dict:
        """Wazuh-origin rows from the live webhook feed (allowlisted store only)."""
        rows = [row for row in tail_rows(self._path("feed.jsonl"), FEED_BYTES)
                if isinstance(row, dict) and row.get("source") == "wazuh"]
        return {"available": True, "count": len(rows)}

    def events(self, *, q: str = "", severity: str = "", host: str = "", src: str = "",
               dst: str = "", user: str = "", category: str = "", rule: str = "",
               date_from: str = "", date_to: str = "", limit: int = 50,
               offset: int = 0) -> dict:
        rows = self.all_events()
        q = q.strip().lower()
        filtered = []
        for row in rows:
            if severity and row["severity"] != severity:
                continue
            if host and host.lower() not in row["agent"].lower():
                continue
            if src and src.lower() not in (row["src_ip"] or "").lower():
                continue
            if dst and dst.lower() not in (row["dst_ip"] or "").lower():
                continue
            if user and user.lower() not in (row["username"] or "").lower():
                continue
            if category and category.lower() not in row["category"].lower():
                continue
            if rule and rule not in row["rule_id"]:
                continue
            if date_from and row["ts"][:10] < date_from:
                continue
            if date_to and row["ts"][:10] > date_to:
                continue
            if q and q not in " ".join((row["description"], row["rule_id"], row["event_id"],
                                        row["agent"], row["src_ip"] or "", row["dst_ip"] or "",
                                        row["raw"][:2000])).lower():
                continue
            filtered.append(row)
        limit = max(1, min(int(limit or 50), 200))
        offset = max(0, int(offset or 0))
        return {"total": len(filtered), "offset": offset, "limit": limit,
                "events": filtered[offset:offset + limit],
                "agents": agent_summary(rows),
                "categories": sorted({e["category"] for e in rows}),
                "scanned": len(rows), "truncated_scan": len(rows) >= MAX_EVENTS}

    def event(self, event_id: str) -> dict | None:
        for row in self.all_events():
            if row["event_id"] == event_id:
                raw = None
                # Parent stores stay authoritative; V2 raw is the fallback.
                paths = (self._path("feed.jsonl"), self._path("ingest.jsonl"),
                         self._v2_ingest_path())
                for path in paths:
                    for candidate in tail_rows(path, FEED_BYTES, limit=MAX_EVENTS):
                        if str(candidate.get("event_id") or "") == event_id:
                            raw = candidate
                            break
                    if raw:
                        break
                triage = next((r for r in tail_rows(self._path("triage.jsonl"), TRIAGE_BYTES)
                               if str(r.get("event_id") or "") == event_id), None)
                return {"event": row, "raw": raw, "triage": _triage_view(triage)}
        return None

    def trace(self, event_id: str) -> dict | None:
        """Observed links for one event across TI, AI and SOAR stores.

        Only stored references are followed. Missing links are reported as gaps,
        never inferred, generated or replayed as live evidence.
        """
        detail = self.event(event_id)
        if detail is None:
            return None
        eid = str(event_id)
        # refs are capped at 20 in threat_intel(), so an event's own IOC can be
        # missing from them; fall back to the indicator values on the event.
        ind = detail["event"].get("indicators") or {}
        own = {str(v): kind for kind in ("ip", "domain", "hash")
               for v in (ind.get(kind) or []) if v}
        ti = [i for i in self.threat_intel()["indicators"]
              if eid in i.get("refs", []) or i.get("indicator") in own]
        if not ti:
            ti = [{"indicator": v, "type": kind, "refs": [eid], "enrichment": [],
                   "last_seen": detail["event"].get("ts")}
                  for v, kind in own.items()]
        ai = []
        for path in (self.root / "v2" / "chat-conversations.jsonl",
                     self._path("chat-conversations.jsonl")):
            for row in tail_rows(path, 4 << 20, limit=500):
                refs = [str(r) for r in (row.get("references") or [])]
                if eid in refs:
                    ai.append({"ts": row.get("ts"), "by": row.get("by"),
                               "mode": row.get("mode"),
                               "question": str(row.get("question") or "")[:300],
                               "answer": str(row.get("answer") or "")[:800],
                               "references": refs[:12]})
        # The FP/TP decision lives in triage.jsonl, not chat-conversations.jsonl.
        triage = detail.get("triage") or {}
        if triage.get("ai_decision"):
            ai.append({
                "ts": triage.get("scored_at"),
                "by": triage.get("model") or triage.get("engine") or "ai-engine",
                "mode": "stored triage decision",
                "question": "FP/TP assessment (triage.jsonl)",
                "answer": (f"{triage.get('verdict_label') or triage['ai_decision'].upper()}"
                           f" · confidence {triage.get('confidence')}"
                           f" · {str(triage.get('triage_reason') or '')[:280]}"),
                "references": [eid],
            })
        actions = [r for r in tail_rows(self._path("soar-actions.jsonl"), 1 << 20, limit=500)
                   if str(r.get("event_id") or "") == eid]
        engine_actions, incident_ids = [], []
        try:
            uri = f"file:{self._path('icmp-soar.db').as_posix()}?mode=ro"
            con = sqlite3.connect(uri, uri=True, timeout=2)
            try:
                incident_ids = [r[0] for r in con.execute(
                    "SELECT incident_id FROM incidents WHERE event_id=?", (eid,))]
                for inc in incident_ids:
                    for r in con.execute(
                            "SELECT action_id, action, target, state, proposed_by, created_at,"
                            " exec_result, verify_result, rollback_status FROM actions"
                            " WHERE incident_id=?", (inc,)):
                        engine_actions.append(dict(zip(
                            ("action_id", "action", "target", "state", "proposed_by",
                             "created_at", "execution_result", "verification_result",
                             "rollback_status"), r)))
            finally:
                con.close()
        except (sqlite3.Error, OSError):
            incident_ids, engine_actions = [], []
        audit = []
        for row in tail_rows(self._path("icmp-soar.audit.jsonl"), 1 << 20, limit=500):
            blob = json.dumps(row, default=str)
            if eid in blob or any(inc in blob for inc in incident_ids):
                audit.append(row)
        links = {"threat_intel": bool(ti), "ai": bool(ai),
                 "soar": bool(actions or engine_actions or audit)}
        gaps = [f"No stored {name} record references this event id."
                for name, present in links.items() if not present]
        return {**detail, "event_id": eid,
                "trace": {"threat_intelligence": ti, "ai": ai,
                          "soar": {"recorded": actions, "engine": engine_actions,
                                   "audit": audit[-12:]},
                          "links": links, "gaps": gaps}}

    def triage_rows(self, limit: int = 400) -> list[dict]:
        return list(tail_rows(self._path("triage.jsonl"), TRIAGE_BYTES, limit=limit))

    def endpoints(self) -> list[dict]:
        groups: dict[str, dict] = {}
        for event in self.all_events():
            key = event["agent"]
            rec = groups.setdefault(key, {"hostname": key, "agent_id": event["agent_id"],
                                          "ip": event["agent_ip"], "alerts": 0,
                                          "high_alerts": 0, "last_seen": "", "epoch": 0.0,
                                          "categories": collections.Counter()})
            rec["alerts"] += 1
            rec["high_alerts"] += 1 if event["level"] >= 10 else 0
            if event["epoch"] > rec["epoch"]:
                rec["epoch"] = event["epoch"]
                rec["last_seen"] = event["ts"]
                rec["ip"] = event["agent_ip"] or rec["ip"]
            rec["categories"][event["category"]] += 1
        out = []
        for rec in groups.values():
            rec["top_categories"] = rec.pop("categories").most_common(5)
            rec.pop("epoch")
            rec["os"] = "not reported by source"
            rec["risk"] = ("high" if rec["high_alerts"] >= 5 else
                           "medium" if rec["high_alerts"] else "low")
            out.append(rec)
        return sorted(out, key=lambda r: (-r["high_alerts"], -r["alerts"]))

    def overview(self, incidents: list[dict] | None = None) -> dict:
        events = self.all_events()
        triage = self.triage_rows(VERDICT_SCAN_LIMIT)
        incidents = incidents or []
        buckets = incident_buckets(incidents)
        sev = collections.Counter(e["severity"] for e in events)
        cats = collections.Counter(e["category"] for e in events)
        sources = collections.Counter(e["src_ip"] for e in events if e["src_ip"])
        agents = collections.Counter(e["agent"] for e in events)
        days = collections.Counter(e["ts"][:10] for e in events if e["ts"])
        verdicts = collections.Counter(str(r.get("verdict") or "unknown") for r in triage)
        endpoints = self.endpoints()
        ti_matches = sum(1 for e in events
                         if e["enrichment"] or any((e["indicators"] or {}).get(k)
                                                   for k in ("ip", "domain", "hash")))
        inc_days = collections.Counter(
            str(i.get("created_at") or "")[:10] for i in incidents if i.get("created_at"))
        active, resolved = buckets["active"], buckets["resolved"]
        return {
            "generated_at": _now().isoformat(),
            "totals": {
                "events": len(events), "critical": sev["critical"], "high": sev["high"],
                "medium": sev["medium"], "low": sev["low"],
                "incidents": len(incidents), "incidents_active": active,
                "incidents_resolved": resolved, "endpoints": len(endpoints),
                "high_risk_endpoints": sum(1 for e in endpoints if e["risk"] == "high"),
                "ti_matches": ti_matches,
            },
            "charts": {
                "events_over_time": [{"day": d, "events": days[d]} for d in sorted(days)[-14:]],
                "severity_distribution": [{"label": k, "value": sev[k]}
                                          for k in ("critical", "high", "medium", "low")],
                "incident_trends": [{"day": d, "incidents": inc_days[d]}
                                    for d in sorted(inc_days)[-14:]],
                "top_categories": [{"label": k, "value": v} for k, v in cats.most_common(8)],
                "top_sources": [{"label": k, "value": v} for k, v in sources.most_common(8)],
                "endpoint_status": [{"label": e["hostname"], "value": e["alerts"]}
                                    for e in endpoints[:8]],
            },
            "recent_events": events[:12],
            "high_severity_events": [e for e in events
                                     if e["severity"] in ("critical", "high")][:12],
            "top_targeted_endpoints": agents.most_common(8),
            "agent_summary": agent_summary(events),
            "verdict_distribution": verdicts.most_common(),
            "verdict_scan": {"limit": VERDICT_SCAN_LIMIT, "rows": len(triage),
                             "truncated": len(triage) >= VERDICT_SCAN_LIMIT,
                             "source": "triage.jsonl (bounded tail)",
                             "incident_buckets": buckets},
            "data_status": "available" if events else "no records in bounded scan",
            "scan_note": "Bounded tail of v2/ingest.jsonl + ingest.jsonl + feed.jsonl, "
                         "deduplicated by event_id.",
        }

    def network_events(self, limit: int = 150) -> list[dict]:
        return [e for e in self.all_events()
                if any(h in " ".join(e["groups"]).lower() for h in NETWORK_HINTS)
                or (e["src_ip"] and e["dst_ip"])][:limit]

    def web_events(self, limit: int = 150) -> list[dict]:
        return [e for e in self.all_events()
                if any(h in " ".join(e["groups"]).lower() for h in WEB_HINTS)
                or e["rule_id"] in {"100400", "100401", "100402"}][:limit]

    def threat_intel(self) -> dict:
        iocs: dict[str, dict] = {}
        enriched = 0
        for event in self.all_events():
            if event["enrichment"]:
                enriched += 1
            ind = event["indicators"]
            values: list[tuple[str, str]] = []
            for kind in ("ip", "domain", "hash"):
                values += [(kind, str(v)) for v in (ind.get(kind) or []) if v]
            for kind, value in values:
                rec = iocs.setdefault(value, {"indicator": value, "type": kind,
                                              "refs": [], "first_seen": event["ts"],
                                              "last_seen": event["ts"], "enrichment": []})
                if len(rec["refs"]) < 20 and event["event_id"] not in rec["refs"]:
                    rec["refs"].append(event["event_id"])
                rec["last_seen"] = max(rec["last_seen"], event["ts"])
                rec["first_seen"] = min(rec["first_seen"], event["ts"])
                rec["enrichment"] = sorted(set(rec["enrichment"] + event["enrichment"]))
        provider_flags = {name: bool(any(os.environ.get(e) for e in envs))
                          for name, envs in (("VirusTotal", ("VIRUSTOTAL_KEY", "AEGIS_VT_API_KEY")),
                                             ("AbuseIPDB", ("ABUSEIPDB_KEY",)),
                                             ("AlienVault OTX", ("OTX_KEY",)))}
        return {
            "indicators": sorted(iocs.values(), key=lambda r: -len(r["refs"]))[:200],
            "total_indicators": len(iocs),
            "events_with_enrichment": enriched,
            "provider_flags": provider_flags,
            "note": ("Keys are loaded into the V2 process from conf\\vars.env. VirusTotal lookups "
                     "run live; AbuseIPDB and OTX keys are present for status only. Indicators "
                     "below come from collected telemetry."),
        }

    def analytics(self) -> dict:
        events = self.all_events()
        triage = self.triage_rows(VERDICT_SCAN_LIMIT)
        by_category = collections.Counter(e["category"] for e in events)
        by_severity = collections.Counter(e["severity"] for e in events)
        by_source = collections.Counter(e["src_ip"] for e in events if e["src_ip"])
        by_agent = collections.Counter(e["agent"] for e in events)
        verdicts = collections.Counter(str(r.get("verdict") or "unknown") for r in triage)
        days = collections.Counter(e["ts"][:10] for e in events if e["ts"])
        trend = [{"day": day, "events": days[day]}
                 for day in sorted(days)[-14:]]
        checks = (
            ("authentication_anomalies", lambda e: e["category"] == "Authentication"),
            ("brute_force", lambda e: "failed" in e["description"].lower()
             or e["rule_id"] in {"100104", "100215"}),
            ("suspicious_process", lambda e: e["category"] in
             ("Process Execution", "Persistence", "Privilege Escalation")),
            ("network_anomalies", lambda e: e["category"] in
             ("Network IDS", "Network Flow", "Firewall", "DNS")),
            ("web_attacks", lambda e: e["category"] == "Web Application"),
            ("malware_indicators", lambda e: e["category"] == "Malware"
             or "malware" in " ".join(e["groups"]).lower()),
            ("endpoint_behavior", lambda e: e["category"] in
             ("Endpoint", "File Integrity", "Active Directory")),
            ("ti_correlations", lambda e: bool(e["enrichment"])
             or any((e["indicators"] or {}).get(k) for k in ("ip", "domain", "hash"))),
        )
        findings = {}
        for name, predicate in checks:
            matched = [e for e in events if predicate(e)]
            findings[name] = {
                "count": len(matched),
                "status": "available" if matched else "no matching records",
                "top_rules": collections.Counter(e["rule_id"] for e in matched).most_common(5),
                "sample": [{"event_id": e["event_id"], "ts": e["ts"],
                            "description": e["description"], "severity": e["severity"]}
                           for e in matched[:5]],
            }
        return {
            "total_events": len(events), "scanned_events": len(events),
            "severity": by_severity.most_common(), "categories": by_category.most_common(12),
            "top_sources": by_source.most_common(12), "top_endpoints": by_agent.most_common(12),
            "verdicts": verdicts.most_common(), "event_trend": trend,
            "verdict_scan": {"limit": VERDICT_SCAN_LIMIT, "rows": len(triage),
                             "truncated": len(triage) >= VERDICT_SCAN_LIMIT,
                             "source": "triage.jsonl (bounded tail)"},
            "findings": findings,
            "scan_note": "Bounded tail of v2/ingest.jsonl + ingest.jsonl + feed.jsonl; "
                         f"verdicts use the same {VERDICT_SCAN_LIMIT}-row triage scan as Overview.",
            "data_status": "available" if events else "no records in bounded scan",
        }

    def soar(self) -> dict:
        actions = list(tail_rows(self._path("soar-actions.jsonl"), 1 << 20, limit=200))
        audit = list(tail_rows(self._path("icmp-soar.audit.jsonl"), 1 << 20, limit=200))
        states = {}
        db_status = "unavailable"
        try:
            uri = f"file:{self._path('icmp-soar.db').as_posix()}?mode=ro"
            with sqlite3.connect(uri, uri=True, timeout=2) as con:
                states = dict(con.execute(
                    "SELECT state, COUNT(*) FROM actions GROUP BY state ORDER BY 2 DESC"))
                db_status = "read-only query ok"
        except (sqlite3.Error, OSError) as exc:
            db_status = f"read-only query failed: {type(exc).__name__}"
        # shortcut: same default as engines/aegis_fwctl.py; kept local so data.py stays read-only.
        socket_path = os.environ.get("AEGIS_FWCTL_SOCKET", "/run/aegis/fwctl.sock")
        adapter_present = bool(socket_path) and Path(socket_path).exists()
        return {
            "actions": list(reversed(actions)), "audit_tail": list(reversed(audit)),
            "engine_states": states, "db_status": db_status,
            "execution_enabled": adapter_present,
            "adapter_present": adapter_present,
            "readonly_reason": [
                "V2 execution is admin-only, CSRF-gated and dry-run by default; it is "
                "separate from the unverified :8099 control path.",
                "No external effect is requested unless an admin explicitly opts in "
                "with --execute / dry_run=false and a distinct approver is bound.",
                "The fwctl client validates action, IP/CIDR, protected networks and TTL, "
                "then reads back state and rolls back on failed verification; without "
                "an authorized socket it fails closed and records 'failed'.",
                "The live :8099 path is still untrusted: interpolated shell nftables, "
                "shared Basic approval, no CSRF and no readback. V2 never proxies it.",
                "HTTP 200 must never be interpreted as successful containment.",
            ],
            "safety_requirements": {
                "token_bound_approval": False, "approval_expiration": True,
                "separate_requester_approver": True, "rbac_authorization": True,
                "target_allowlist": True, "input_validation": True,
                "csrf_protection": True, "audit_logging": True,
                "execution_result_verification": True, "rollback_verification": True,
                "safe_failure_handling": True,
            },
        }

    def data_health(self) -> dict:
        files = {}
        for name in ("feed.jsonl", "ingest.jsonl", "triage.jsonl", "incidents.jsonl"):
            path = self._path(name)
            try:
                stat = path.stat()
                files[name] = {"available": True, "bytes": stat.st_size,
                               "modified": datetime.fromtimestamp(
                                   stat.st_mtime, timezone.utc).isoformat()}
            except OSError:
                files[name] = {"available": False, "bytes": 0, "modified": None}
        try:
            v2_stat = self._v2_ingest_path().stat()
            v2_ingest = {"available": True, "bytes": v2_stat.st_size,
                         "modified": datetime.fromtimestamp(
                             v2_stat.st_mtime, timezone.utc).isoformat()}
        except OSError:
            v2_ingest = {"available": False, "bytes": 0, "modified": None}
        events = self.all_events()
        latest = next((e["ts"] for e in events if e["ts"]), None)
        age = None
        stamp = _parse_ts(latest) if latest else None
        if stamp:
            age = int((_now() - stamp).total_seconds())
        return {"files": files, "v2_ingest": v2_ingest, "last_event_ts": latest,
                "last_event_age_seconds": age,
                "bounded_scan_events": len(events),
                "ingestion_status": "active" if age is not None and age < 86400
                else "stale or unknown"}
