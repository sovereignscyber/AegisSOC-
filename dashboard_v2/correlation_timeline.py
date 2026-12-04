"""Bounded, deterministic multi-event correlation for V2 AI investigation.

This module is pure: it groups already-persisted ``aegis.alert.v3`` rows and
returns evidence-backed summaries. It never writes a store, calls a provider,
executes a response, or claims causality from weak dimensions such as severity,
rule level or a shared MITRE technique alone.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .data import _parse_ts, _severity, normalize, tail_rows

DEFAULT_WINDOW_SECONDS = 900
DEFAULT_MAX_EVENTS = 8
DEFAULT_MAX_SCAN = 5000
DEFAULT_TAIL_BYTES = 4 << 20
_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_TZ_RE = re.compile(r"(?:Z|[+-]\d{2}:?\d{2})$", re.IGNORECASE)
_STAMP_PATHS = ("timestamp", "forwarded_at", "timestamps.alert_utc",
                "timestamps.alert", "timestamps.forwarded_utc")
_FLOW_PATHS = ("data.uid", "data.flow_id", "data.flow_uid", "network.flow_id")
_RELATED_PATHS = ("correlation.related_event_ids", "correlation.event_ids")
_UNSUPPORTED_DIMENSIONS = (
    "severity, rule level and a rule id are never correlation evidence",
    "a shared MITRE technique alone is not correlation evidence",
    "a shared IP or agent alone is not a strong relationship",
    "a source incident_key is a grouping label, not causal or incident evidence",
    "timestamp proximity and timeline order are not causal claims",
    "attack sequences are hypotheses; only direct causal evidence may confirm one",
    "there is no indexed incident lookup; retrieval is a bounded tail scan",
)
_SAME_SOURCE_GROUP = "same_source_group"
_STRONG_RELATIONSHIP = "strong_evidence_relationship"
_POSSIBLE_RELATIONSHIP = "possible_relationship"
_UNRELATED = "unrelated"
_RELATIONSHIP_SEMANTICS = {
    _SAME_SOURCE_GROUP: ("The source emitted the same grouping key; this is not "
                         "confirmed incident identity or causal evidence."),
    _STRONG_RELATIONSHIP: ("Explicit shared evidence passed scope and consistency "
                           "checks; this is not causal proof."),
    _POSSIBLE_RELATIONSHIP: ("Plausible but incomplete or weakly corroborated "
                             "evidence; uncertainty remains."),
    _UNRELATED: ("Insufficient, contradictory or out-of-window evidence; events "
                 "stay separate."),
    "confirmed_relationships_compatibility": (
        "Compatibility alias for strong_evidence_relationship records only. It "
        "never means confirmed incident identity or confirmed causality."),
    "suspected_relationships_compatibility": (
        "Compatibility alias for possible_relationship and same_source_group "
        "records only; none is a confirmed incident."),
}


@dataclass(frozen=True)
class CorrelationConfig:
    """Explicit bounds. All limits are inclusive; invalid env values fall back."""

    window_seconds: int = DEFAULT_WINDOW_SECONDS
    max_events: int = DEFAULT_MAX_EVENTS
    max_scan: int = DEFAULT_MAX_SCAN
    tail_bytes: int = DEFAULT_TAIL_BYTES

    def bounded(self) -> "CorrelationConfig":
        return CorrelationConfig(
            window_seconds=max(1, min(int(self.window_seconds), 86400)),
            max_events=max(2, min(int(self.max_events), 32)),
            max_scan=max(10, min(int(self.max_scan), 20000)),
            tail_bytes=max(65536, min(int(self.tail_bytes), 16 << 20)),
        )


def config_from_env() -> CorrelationConfig:
    """Only two non-secret bounds are configurable; no service or model config."""
    def value(name: str, default: int) -> int:
        try:
            return int(os.environ.get(name, default))
        except (TypeError, ValueError):
            return default

    return CorrelationConfig(
        window_seconds=value("AEGIS_V2_CORRELATION_WINDOW_SECONDS",
                             DEFAULT_WINDOW_SECONDS),
        max_events=value("AEGIS_V2_CORRELATION_MAX_EVENTS", DEFAULT_MAX_EVENTS),
    ).bounded()


def payload_sha256(payload: dict) -> str:
    """Canonical V2 digest, identical to service.py and AIQueue."""
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def collect_rows(path: Path, config: CorrelationConfig | None = None) -> list[dict]:
    """Read the existing persisted tail; no new store or index is introduced."""
    cfg = (config or config_from_env()).bounded()
    return list(tail_rows(Path(path), cfg.tail_bytes, limit=cfg.max_scan))


def _path(obj, path: str):
    current = obj
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def _text(value, limit: int = 256) -> str:
    if value is None or isinstance(value, (dict, list, tuple)):
        return ""
    return str(value).strip()[:limit]


def _unique(values) -> list[str]:
    if values is None:
        return []
    if not isinstance(values, (list, tuple, set, frozenset)):
        values = [values]
    return sorted({str(value) for value in values if value not in (None, "")})


def _now_z(now: datetime | None = None) -> str:
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stamp(payload: dict, now: datetime | None = None) -> dict:
    found: list[dict] = []
    notes: list[str] = []
    for path in _STAMP_PATHS:
        raw = _path(payload, path)
        if raw is None or str(raw).strip() == "":
            continue
        parsed = _parse_ts(str(raw))
        if parsed is None:
            notes.append(f"timestamp_invalid:{path}")
            continue
        utc = _utc(parsed)
        found.append({"path": path, "value": str(raw), "utc": utc,
                      "assumed_utc": not _TZ_RE.search(str(raw).strip())})
    chosen = found[0] if found else None
    conflicts: list[dict] = []
    for row in found[1:]:
        if row["utc"] != chosen["utc"]:
            conflicts.append({"path": row["path"], "value": row["value"],
                              "utc": row["utc"], "conflicts_with": chosen["path"]})
            notes.append(f"timestamp_conflict:{row['path']}")
    if any(row["assumed_utc"] for row in found):
        notes.append("timestamp_timezone_assumed_utc")
    if chosen is None:
        notes.append("timestamp_missing")
        return {"timestamp": None, "utc": None, "source": None,
                "conflicts": conflicts, "notes": notes, "fallback": False}
    return {"timestamp": chosen["value"], "utc": chosen["utc"],
            "source": chosen["path"], "conflicts": conflicts,
            "notes": notes, "fallback": False}


def _utc(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _values(value) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [_text(item) for item in value if _text(item)]
    return [_text(value)] if _text(value) else []


def _fields(payload: dict, digest: str) -> dict:
    norm = normalize(payload, "v2/ingest.jsonl")
    agent = _text(norm.get("agent"))
    groups = norm.get("groups") if isinstance(norm.get("groups"), list) else []
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    correlation = payload.get("correlation") if isinstance(
        payload.get("correlation"), dict) else {}
    techniques = [_text(item) for item in (norm.get("mitre") or [])
                  if _TECHNIQUE_RE.fullmatch(_text(item))]
    components = [name for name in ("suricata", "zeek", "firewall", "dns",
                                    "apache", "syscheck")
                  if any(name in str(group).lower() for group in groups)
                  or name in data]
    flow_ids: list[str] = []
    flow_scopes: dict[str, list[str]] = {}
    for path in _FLOW_PATHS:
        scoped = _unique(_values(_path(payload, path)))[:16]
        if scoped:
            flow_scopes[path] = scoped
            flow_ids.extend(scoped)
    related_ids: list[str] = []
    for path in _RELATED_PATHS:
        related_ids.extend(_values(_path(payload, path)))
    return {
        "event_id": _text(payload.get("event_id") or norm.get("event_id")),
        "incident_key": _text(payload.get("incident_key")),
        "payload_sha256": digest,
        "agent": agent if agent and agent != "unknown" else "",
        "agent_id": _text((payload.get("agent") or {}).get("id")),
        "agent_ip": _text(norm.get("agent_ip")
                          or _path(payload, "agent.ip")),
        "src_ip": _text(norm.get("src_ip")), "dst_ip": _text(norm.get("dst_ip")),
        "username": _text(norm.get("username")),
        "rule_id": _text(norm.get("rule_id")),
        "description": _text(norm.get("description"), 400) or "Wazuh alert",
        "level": int(norm.get("level") or 0),
        "severity": _text(_path(payload, "severity.label")) or _severity(norm.get("level")),
        "source_product": _text(payload.get("source")) or "wazuh",
        "source_components": _unique(components),
        "groups": [str(group) for group in groups][:16],
        "mitre_all": _unique(techniques)[:16],
        "mitre_base": _unique(t for t in techniques if re.fullmatch(r"T\d{4}", t))[:16],
        "flow_ids": _unique(flow_ids)[:16],
        "flow_scopes": flow_scopes,
        "related_ids": _unique(related_ids)[:16],
        "correlation_keys": _unique(_path(payload, "correlation.keys"))[:16],
        "indicators": _unique(_values(_path(payload, "indicators.ip")))[:16],
    }


def _index(rows, primary_event_id: str, primary_payload: dict | None,
           primary_hash: str | None, now: datetime | None) -> tuple[dict, list[str]]:
    notes: list[str] = []
    entries: dict[str, dict] = {}
    primary_event_id = _text(primary_event_id)
    for row in list(rows or []):
        if not isinstance(row, dict):
            continue
        event_id = _text(row.get("event_id"))
        if not event_id:
            notes.append("missing:event_id")
            continue
        payload = primary_payload if event_id == primary_event_id and primary_payload else row
        digest = primary_hash if event_id == primary_event_id and primary_hash \
            else payload_sha256(payload)
        stamp = _stamp(payload, now)
        if event_id == primary_event_id and stamp["timestamp"] is None:
            stamp["timestamp"] = _now_z(now)
            stamp["utc"] = stamp["timestamp"]
            stamp["source"] = "worker_received_utc"
            stamp["fallback"] = True
            stamp["notes"].append("timestamp_missing:primary_fallback_marked")
        fields = _fields(payload, digest)
        fields["event_id"] = event_id
        entry = {"payload": payload, "digest": digest, "stamp": stamp,
                 "fields": fields, "notes": list(stamp["notes"])}
        if not fields["rule_id"]:
            entry["notes"].append("missing:rule_id")
        if not fields["agent"]:
            entry["notes"].append("missing:agent")
        previous = entries.get(event_id)
        if previous is not None:
            if previous["digest"] == digest:
                notes.append(f"duplicate_event_id:{event_id}")
            else:
                notes.append(f"conflicting_payload_hash:{event_id}")
                # Deterministic selection independent of tail ordering.
                if digest < previous["digest"] and event_id != primary_event_id:
                    entries[event_id] = entry
            continue
        entries[event_id] = entry
    if primary_event_id not in entries and primary_payload is not None:
        digest = primary_hash or payload_sha256(primary_payload)
        stamp = _stamp(primary_payload, now)
        if stamp["timestamp"] is None:
            stamp["timestamp"] = _now_z(now)
            stamp["utc"] = stamp["timestamp"]
            stamp["source"] = "worker_received_utc"
            stamp["fallback"] = True
            stamp["notes"].append("timestamp_missing:primary_fallback_marked")
        fields = _fields(primary_payload, digest)
        fields["event_id"] = primary_event_id
        entries[primary_event_id] = {"payload": primary_payload, "digest": digest,
                                     "stamp": stamp, "fields": fields,
                                     "notes": list(stamp["notes"])}
    return entries, _unique(notes)


def _detail(field: str, value, status: str = "matched") -> dict:
    return {"field": field, "value": _text(value, 128), "status": status}


def _conflict(field: str, left, right, why: str) -> dict:
    return {"field": field, "left": _text(left, 128), "right": _text(right, 128),
            "status": "conflicting", "reason": why}


def _window_evaluation(a: dict, b: dict, config: CorrelationConfig) -> dict:
    """Evaluate the configured window without rewriting any timestamp meaning."""
    markers = _unique([note for entry in (a, b)
                       for note in (entry["stamp"].get("notes") or [])])
    first, second = a["stamp"]["utc"], b["stamp"]["utc"]
    if not (first and second):
        return {"delta_s": None, "window_s": config.window_seconds, "within": None,
                "verified": False, "markers": _unique(markers + ["timestamp_missing_or_invalid"])}
    delta = abs((datetime.fromisoformat(first.replace("Z", "+00:00"))
                 - datetime.fromisoformat(second.replace("Z", "+00:00"))).total_seconds())
    weak = any(token in marker for marker in markers for token in
               ("timestamp_conflict", "timestamp_missing", "timestamp_invalid",
                "timestamp_timezone_assumed_utc"))
    return {"delta_s": int(delta), "window_s": config.window_seconds,
            "within": delta <= config.window_seconds,
            "verified": delta <= config.window_seconds and not weak,
            "markers": markers}


def _relation(kind: str, confidence: float, *, primary_id: str, related_event_id: str,
              window: dict, matched=(), conflicts=(), extras=(), notes=(),
              rationale: str = "", observation: str = "inferred",
              reason: str = "") -> dict:
    matched = list(matched)
    conflicts = list(conflicts)
    evidence = [f"{row['field']}={row['value']}" for row in matched] + list(extras)
    return {
        "kind": kind, "type": kind, "confidence": round(float(confidence), 3),
        "primary_event_id": primary_id, "related_event_id": related_event_id,
        "evidence_fields": _unique([row["field"] for row in matched]),
        "evidence_values": matched, "evidence": _unique(evidence),
        "timestamp_window": dict(window), "conflicting_evidence": conflicts,
        "confidence_rationale": rationale or reason, "observation": observation,
        "reason": reason or rationale, "notes": _unique(notes),
        "causal": False, "incident_identity_claim": False,
    }


def _identity_conflicts(left: dict, right: dict) -> list[dict]:
    conflicts = []
    for field in ("agent_id", "agent", "agent_ip"):
        first, second = left.get(field), right.get(field)
        if first and second and first != second:
            conflicts.append(_conflict(field, first, second, "contradictory_identity"))
    return conflicts


def _consistent_flow(left: dict, right: dict, conflicts: list, matched: list) -> bool:
    """A flow id is usable only with the same path, source scope and endpoints."""
    for flow_id in sorted(set(left["flow_ids"]) & set(right["flow_ids"])):
        left_paths = sorted(path for path, values in (left.get("flow_scopes") or {}).items()
                            if flow_id in values)
        right_paths = sorted(path for path, values in (right.get("flow_scopes") or {}).items()
                             if flow_id in values)
        common = sorted(set(left_paths) & set(right_paths))
        if not common:
            conflicts.append(_conflict("flow_scope", ",".join(left_paths) or "-",
                                       ",".join(right_paths) or "-",
                                       f"flow_id={flow_id} has no common field scope"))
            continue
        if (left["source_product"] and right["source_product"]
                and left["source_product"] != right["source_product"]):
            conflicts.append(_conflict("source_product", left["source_product"],
                                       right["source_product"], "flow_scope_mismatch"))
            continue
        left_components, right_components = (set(left["source_components"]),
                                             set(right["source_components"]))
        if left_components and right_components and not (left_components & right_components):
            conflicts.append(_conflict("source_components",
                                       ",".join(sorted(left_components)),
                                       ",".join(sorted(right_components)),
                                       "flow_scope_mismatch"))
            continue
        if not (left["src_ip"] and right["src_ip"] and left["src_ip"] == right["src_ip"]
                and left["dst_ip"] and right["dst_ip"] and left["dst_ip"] == right["dst_ip"]):
            conflicts.append(_conflict(
                "network_endpoints", f"{left['src_ip'] or '-'}->{left['dst_ip'] or '-'}",
                f"{right['src_ip'] or '-'}->{right['dst_ip'] or '-'}",
                "flow_endpoints_inconsistent"))
            continue
        matched.append(_detail("flow_ids", flow_id))
        matched.append(_detail("flow_scope", ",".join(common)))
        return True
    return False


def _compare(a: dict, b: dict, config: CorrelationConfig) -> dict:
    left, right = a["fields"], b["fields"]
    primary_id, related_id = left["event_id"], right["event_id"]
    window = _window_evaluation(a, b, config)
    notes: list[str] = []
    matched: list[dict] = []
    conflicts: list[dict] = []
    extras: list[str] = []
    a_key, b_key = left["incident_key"], right["incident_key"]
    source_group = bool(a_key and b_key and a_key == b_key)
    if source_group:
        matched.append(_detail("incident_key", a_key))
        notes.append("source_grouping_not_incident_identity")
    if window["delta_s"] is None:
        extras.append("time_window_unverified")
        notes.append("timestamp_missing_or_invalid")
    else:
        extras.append(f"within_window_s={window['delta_s']}" if window["within"]
                      else f"delta_s={window['delta_s']}")
    notes.extend(marker for marker in window["markers"]
                 if any(token in marker for token in ("conflict", "missing", "invalid", "assumed")))

    def result(kind, confidence, rationale, observation, extra_notes=()):
        return _relation(kind, confidence, primary_id=primary_id,
                         related_event_id=related_id, window=window, matched=matched,
                         conflicts=conflicts, extras=extras,
                         notes=notes + list(extra_notes), rationale=rationale,
                         observation=observation)

    if window["within"] is False:
        extras.append("outside_window")
        return result(_UNRELATED, 0.0, "outside the configured investigation window",
                      "observed", ["incident_boundary_preserved"])
    if a_key and b_key and not source_group:
        extras.append("incident_key_mismatch")
        return result(_UNRELATED, 0.0, "source grouping keys differ",
                      "observed", ["incident_boundary_preserved"])

    conflicts.extend(_identity_conflicts(left, right))
    flow_ok = _consistent_flow(left, right, conflicts, matched)
    if conflicts:
        return result(_UNRELATED, 0.0,
                      "contradictory identity or asset evidence prevents merging",
                      "observed", ["incident_boundary_preserved"])

    agent_shared = bool(left["agent"] and left["agent"] == right["agent"])
    user_shared = bool(left["username"] and left["username"] == right["username"])
    src_shared = bool(left["src_ip"] and left["src_ip"] == right["src_ip"])
    dst_shared = bool(left["dst_ip"] and left["dst_ip"] == right["dst_ip"])
    declared = sorted(set(left["related_ids"]) & {right["event_id"]}
                      | set(right["related_ids"]) & {left["event_id"]})
    mitre = sorted(set(left["mitre_all"]) & set(right["mitre_all"]))
    if agent_shared:
        matched.append(_detail("agent", left["agent"]))
    if user_shared:
        matched.append(_detail("username", left["username"]))
    if left["agent_id"] and left["agent_id"] == right["agent_id"]:
        matched.append(_detail("agent_id", left["agent_id"]))
    if left["agent_ip"] and left["agent_ip"] == right["agent_ip"]:
        matched.append(_detail("agent_ip", left["agent_ip"]))
    if src_shared:
        matched.append(_detail("src_ip", left["src_ip"]))
    if dst_shared:
        matched.append(_detail("dst_ip", left["dst_ip"]))
    if declared:
        matched.append(_detail("related_ids", ",".join(declared)))
    if mitre:
        matched.append(_detail("mitre", ",".join(mitre)))

    strong_reasons = []
    if flow_ok:
        strong_reasons.append("shared_flow_id_scope_consistent")
    if agent_shared and user_shared:
        strong_reasons.append("shared_agent_and_account")
    if agent_shared and src_shared and dst_shared:
        strong_reasons.append("shared_agent_and_network_pair")
    if strong_reasons:
        if window["verified"]:
            return result(_STRONG_RELATIONSHIP, 0.9,
                          "Explicit shared evidence passed scope and consistency checks: "
                          + ", ".join(strong_reasons), "observed")
        return result(_POSSIBLE_RELATIONSHIP, 0.5,
                      "Strong-looking evidence is not confirmed because timestamp markers "
                      "prevent verified window evaluation: " + ", ".join(strong_reasons),
                      "uncertain", ["time_window_unverified"])

    possible_reasons = []
    if agent_shared:
        possible_reasons.append("shared_agent_alone")
    if user_shared:
        possible_reasons.append("shared_account_alone")
    if src_shared or dst_shared:
        possible_reasons.append("shared_single_ip_alone")
    if declared:
        possible_reasons.append("declared_related_event_id")
    if mitre and (agent_shared or user_shared or src_shared or dst_shared or declared):
        possible_reasons.append("shared_mitre_with_corroboration")
    if possible_reasons:
        return result(_POSSIBLE_RELATIONSHIP, 0.6 if window["verified"] else 0.5,
                      "Incomplete corroboration only: " + ", ".join(possible_reasons),
                      "inferred" if window["verified"] else "uncertain")
    if source_group:
        return result(_SAME_SOURCE_GROUP, 0.3,
                      "Only the source grouping key matches; it is not incident identity "
                      "or causal evidence", "inferred")
    if mitre:
        extras.append("shared_mitre_only")
        return result(_UNRELATED, 0.0, "a shared MITRE technique alone is insufficient",
                      "observed", ["unsupported_causal_dimension:mitre_only"])
    return result(_UNRELATED, 0.0, "no shared evidence passed validation", "observed",
                  ["no_shared_evidence"])


def _timeline_entry(entry: dict, relation: dict, offset: float, base: dict) -> dict:
    fields, stamp = entry["fields"], entry["stamp"]
    return {
        "ts": stamp["timestamp"], "timestamp_utc": stamp["utc"],
        "timestamp_source": stamp["source"], "timestamp_conflicts": stamp["conflicts"],
        "timestamp_fallback": stamp["fallback"],
        "event_id": fields["event_id"], "source_product": fields["source_product"],
        "source_components": fields["source_components"], "agent": fields["agent"],
        "agent_id": fields["agent_id"], "agent_ip": fields["agent_ip"],
        "asset": fields["agent"] or fields["agent_ip"] or fields["dst_ip"] or "",
        "rule_id": fields["rule_id"], "description": fields["description"],
        "severity": fields["severity"], "level": fields["level"],
        "src_ip": fields["src_ip"], "dst_ip": fields["dst_ip"],
        "username": fields["username"], "mitre": fields["mitre_all"],
        "evidence_references": [{"event_id": fields["event_id"],
                                 "payload_sha256": fields["payload_sha256"],
                                 "source": "triage-data/v2/ingest.jsonl"}],
        "relationship": relation, "offset_s": round(offset, 3),
        "incomplete": bool(entry["notes"]), "limitations": _unique(entry["notes"]),
        "provenance": {"event_id": fields["event_id"],
                       "payload_sha256": fields["payload_sha256"],
                       "source": "triage-data/v2/ingest.jsonl",
                       "timestamp_source": stamp["source"],
                       "origin": "observed",
                       "relationship_origin": "primary" if relation["kind"] == "primary"
                       else "derived"},
        "stage": "detection", "what": fields["description"],
        "base_rule_id": base["fields"]["rule_id"],
    }


def build_correlation(rows, primary_event_id: str, *, primary_payload: dict | None = None,
                      primary_hash: str | None = None,
                      config: CorrelationConfig | None = None,
                      now: datetime | None = None) -> dict:
    """Group direct relationships to one primary event; never merge transitively."""
    cfg = (config or config_from_env()).bounded()
    entries, index_notes = _index(rows, primary_event_id, primary_payload,
                                  primary_hash, now)
    primary = entries.get(_text(primary_event_id))
    if primary is None:
        raise ValueError("primary event is not available for correlation")

    classified: dict[str, dict] = {}
    for event_id in sorted(entries):
        if event_id == primary["fields"]["event_id"]:
            continue
        classified[event_id] = _compare(primary, entries[event_id], cfg)
    primary_source_key = primary["fields"]["incident_key"]
    source_group_event_ids = sorted(event_id for event_id in entries
                                    if event_id != primary["fields"]["event_id"]
                                    and primary_source_key
                                    and entries[event_id]["fields"]["incident_key"]
                                    == primary_source_key)
    rank = {_STRONG_RELATIONSHIP: 0, _POSSIBLE_RELATIONSHIP: 1, _SAME_SOURCE_GROUP: 2}
    candidates = sorted(
        (event_id for event_id, rel in classified.items() if rel["kind"] != _UNRELATED),
        key=lambda event_id: (rank.get(classified[event_id]["kind"], 9),
                              entries[event_id]["stamp"]["utc"] or "", event_id))
    included = candidates[:max(0, cfg.max_events - 1)]
    truncated = len(candidates) > len(included)
    selected = sorted(
        [primary["fields"]["event_id"]] + included,
        key=lambda event_id: (entries[event_id]["stamp"]["utc"] or "",
                              entries[event_id]["fields"]["event_id"]))
    dated = [entries[eid]["stamp"]["utc"] for eid in selected
             if entries[eid]["stamp"]["utc"]]
    base_utc = min(dated) if dated else None
    base = primary
    timeline = []
    for event_id in selected:
        entry = entries[event_id]
        relation = ({"kind": "primary", "confidence": 1.0, "evidence": ["primary_event"],
                     "notes": [], "reason": ""} if event_id == primary["fields"]["event_id"]
                    else classified[event_id])
        utc = entry["stamp"]["utc"]
        offset = 0.0
        if utc and base_utc:
            offset = max(0.0, (datetime.fromisoformat(utc.replace("Z", "+00:00"))
                               - datetime.fromisoformat(base_utc.replace("Z", "+00:00"))).total_seconds())
        timeline.append(_timeline_entry(entry, relation, offset, base))

    relationships = [{"event_id": row["event_id"], **row["relationship"]}
                     for row in timeline if row["relationship"]["kind"] != "primary"]
    confirmed = [row for row in relationships if row["kind"] == _STRONG_RELATIONSHIP]
    possible = [row for row in relationships if row["kind"] == _POSSIBLE_RELATIONSHIP]
    source_groups = [row for row in relationships if row["kind"] == _SAME_SOURCE_GROUP]
    suspected = possible + source_groups
    evidence_relationships = confirmed + possible
    excluded = [{"event_id": event_id, **rel} for event_id, rel in sorted(classified.items())
                if rel["kind"] == _UNRELATED][:32]
    fields = [entries[eid]["fields"] for eid in selected]
    notes = list(index_notes)
    for event_id in selected:
        notes.extend(entries[event_id]["notes"])
    if truncated:
        notes.append(f"correlation_truncated:max_events={cfg.max_events}")
    if len(entries) >= cfg.max_scan:
        notes.append(f"scan_truncated:rows={cfg.max_scan}")
    notes = _unique(notes)
    confidence = min([1.0] + [row["confidence"] for row in relationships]) if relationships else 1.0
    window = {"window_seconds": cfg.window_seconds, "max_events": cfg.max_events,
              "scanned_rows": len(entries), "selected_events": len(selected),
              "truncated": truncated, "primary_event_id": primary["fields"]["event_id"],
              "available_from": timeline[0]["ts"] if timeline else None,
              "available_to": timeline[-1]["ts"] if timeline else None}
    event_summaries = [{"event_id": eid, "payload_sha256": entries[eid]["digest"],
                        "timestamp": entries[eid]["stamp"]["timestamp"]}
                       for eid in selected]
    primary_id = primary["fields"]["event_id"]
    attack_sequence = [{
        "event_id": row["event_id"], "ts": row["ts"], "observed": True,
        "causal": False, "hypothesis": True, "status": "hypothesis",
        "supporting_event_ids": _unique([primary_id, row["event_id"]]),
        "relationship_type": row["relationship"]["kind"],
        "ordering_proves_causality": False,
    } for row in timeline]
    attack_hypotheses = [{
        "event_id": row["event_id"], "primary_event_id": primary_id,
        "supporting_event_ids": _unique([primary_id, row["event_id"]]),
        "relationship_type": row["kind"], "evidence_refs": row["evidence_fields"],
        "rationale": row["confidence_rationale"], "status": "hypothesis",
        "causal_claim": False,
    } for row in relationships]
    return {
        "primary_event_id": primary["fields"]["event_id"],
        "incident_key": primary["fields"]["incident_key"],
        "related_event_ids": [eid for eid in selected
                              if eid != primary["fields"]["event_id"]],
        "timeline": timeline, "relationships": relationships,
        "confirmed_relationships": confirmed, "suspected_relationships": suspected,
        "strong_evidence_relationships": confirmed,
        "possible_relationships": possible,
        "same_source_group_relationships": source_groups,
        "source_group_event_ids": source_group_event_ids,
        "evidence_relationships": evidence_relationships,
        "relationship_semantics": dict(_RELATIONSHIP_SEMANTICS),
        "incident_identity_status": "source_grouping_only_not_confirmed",
        "unrelated_events": excluded, "events": [
            {"event_id": eid, "payload": entries[eid]["payload"],
             "payload_sha256": entries[eid]["digest"],
             "timestamp": entries[eid]["stamp"]["timestamp"]} for eid in selected],
        "event_summaries": event_summaries,
        "evidence_references": [{"event_id": row["event_id"],
                                 "payload_sha256": row["payload_sha256"],
                                 "source": "triage-data/v2/ingest.jsonl"}
                                for row in event_summaries],
        "affected_assets": _unique([value for f in fields for value in
                                    (f["agent"], f["agent_ip"], f["src_ip"],
                                     f["dst_ip"]) if value]),
        "affected_accounts": _unique([f["username"] for f in fields if f["username"]]),
        "affected_services": _unique([component for f in fields
                                      for component in f["source_components"]]),
        "attack_sequence": attack_sequence, "attack_hypotheses": attack_hypotheses,
        "correlation_summary": (
            f"{len(selected)} event(s) in the bounded investigation window; "
            f"{len(confirmed)} strong evidence relationship(s), "
            f"{len(possible)} possible relationship(s), "
            f"{len(source_groups)} source-group-only grouping(s), "
            f"{len(excluded)} event(s) excluded as unrelated. No incident identity "
            f"or causality is confirmed by these classifications."),
        "confidence": round(float(confidence), 3),
        "uncertainty": round(1.0 - float(confidence), 3),
        "investigation_window": window,
        "investigation_gaps": _unique(notes + [
            "timeline is observed order, not a causal sequence",
            "source grouping key is not incident identity or causal evidence",
            "attack sequence is a hypothesis, not a confirmed chain",
        ]),
        "recommended_next_steps": _unique([
            f"Review retained raw evidence for {primary['fields']['event_id']}.",
            "Validate possible and source-group-only relationships with host, identity "
            "and network telemetry.",
            "Ask L2 to confirm or reject the observed chronological sequence as a hypothesis.",
        ]),
        "facts": _unique([
            f"primary event {primary['fields']['event_id']}",
            f"timeline of {len(timeline)} observed event(s)",
            f"source incident_key {primary['fields']['incident_key']} is a grouping "
            f"label, not a confirmed incident identity"
            if primary["fields"]["incident_key"] else "source grouping key unavailable",
        ]),
        "inferences": [
            "Correlation classifications are derived evidence assessments, not causal proof.",
            "Timeline order does not prove causality.",
            "Attack sequence rows are hypotheses requiring event-id-backed validation.",
        ],
        "conflicts_and_uncertainty": _unique(notes),
        "unsupported_dimensions": list(_UNSUPPORTED_DIMENSIONS),
        "limitations": notes,
        "evidence_preserved": not any("truncated" in note or "invalid" in note
                                      for note in notes),
    }


def public_correlation(result: dict) -> dict:
    """Copy for prompts/records without raw payloads."""
    return {key: value for key, value in result.items() if key != "events"}
