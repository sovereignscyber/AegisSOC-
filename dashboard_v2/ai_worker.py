"""V2-owned autonomous AI SOC L1 worker for Wazuh webhook alerts.

Durable queue: ``triage-data/v2/ai-l1.db`` (SQLite, WAL).
Analysis cache/audit: ``triage-data/v2/ai-analysis.db`` and
``triage-data/v2/ai-analysis-audit.jsonl`` (via ``incident_analysis``).

The webhook only appends to the queue. Analysis, incident creation and report
generation happen off the request thread. AI identities never call human RBAC
paths; every generated report is ``pending_l2`` and explicitly unapproved.

Severity strategy: the original Wazuh numeric level is never rewritten. V2
display buckets are canonical for the dashboard and escalation; the engine
requires ``event_schema._label`` for ``incident.severity``. Both labels are
sent to the model and stored, and final priority is ``max(V2 display, AI)``.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import math
import os
import re
import sqlite3
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engines"))

import ai_provider  # noqa: E402
import event_schema  # noqa: E402
import incident_analysis as ia  # noqa: E402
import soc_integration as si  # noqa: E402
from soc_chatbot import OfflineProvider  # noqa: E402

from .correlation_timeline import (  # noqa: E402
    _RELATED_PATHS, build_correlation, config_from_env, public_correlation,
)
from .data import DataReader, _parse_ts, _severity, normalize, tail_rows  # noqa: E402
from .service import soc_l1_fields  # noqa: E402
from .synthetic_provenance import (  # noqa: E402
    INVALID, MIXED, PRODUCTION, SYNTHETIC_VERIFIED, UNKNOWN, ProvenanceError,
    VerifiedProvenance, canonical_bytes, canonical_digest,
    normalize_provenance_row, production_provenance,
)

AI_ACTOR = {"username": "ai:v2-l1", "role": "ai"}
QUEUE_FILE = "ai-l1.db"
QUEUE_SCHEMA_VERSION = 2
QUEUE_PROVENANCE_COLUMNS = (
    ("classification", "TEXT NOT NULL DEFAULT 'unknown'"),
    ("dataset_id", "TEXT"),
    ("descriptor_id", "TEXT"),
    ("descriptor_version", "TEXT"),
    ("fixture_path", "TEXT"),
    ("provenance_digest", "TEXT"),
)
ANALYSIS_FILE = "ai-analysis.db"
ANALYSIS_AUDIT_FILE = "ai-analysis-audit.jsonl"
QUEUE_STATUSES = ("pending", "processing", "completed", "completed_with_review",
                  "completed_with_fallback", "failed")
MAX_ATTEMPTS = 3
QUOTA_ERROR = "PROVIDER_QUOTA_429"
BACKOFF_S = (2.0, 10.0, 30.0)
LEASE_S = 60.0
SOURCE_TYPE_HINTS = (
    (("authentication", "auth"), "auth"),
    (("suricata", "zeek", "network", "firewall", "dns"), "network"),
    (("apache", "web", "http"), "application"),
    (("syscheck", "file_integrity"), "endpoint"),
)
_BASE_TECHNIQUE_RE = re.compile(r"^T\d{4}$")
_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|authoriz|api[_-]?key|cookie|session|credential|bearer)",
    re.IGNORECASE)
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
_SENSITIVE_TEXT_RE = re.compile(
    r"\b(authorization|api[_-]?key|token|password|passwd|secret|cookie)\s*[:=]\s*([^\s,;]+)",
    re.IGNORECASE)
MAX_PROJECTION_DEPTH = 6
MAX_PROJECTION_ITEMS = 32
MAX_PROJECTION_STRING = 512
MAX_PROVENANCE_ITEMS = 64
MAX_PROVENANCE_VALUE = 256


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class ProductionProvenanceVerifier:
    """Explicit production opt-in: binds each real alert by canonical digest.

    Constructed only when the operator sets ``AEGIS_ALLOW_PRODUCTION_AI``.
    It never upgrades classification: production stays production, and the
    worker still needs ``allow_production=True`` to accept it.
    """

    def verify_batch(self, payloads) -> list[VerifiedProvenance]:
        payloads = list(payloads)
        if not payloads:
            raise ProvenanceError("EMPTY_BATCH")
        return [production_provenance(canonical_digest(payload))
                for payload in payloads]


@dataclass(frozen=True)
class _EvidenceBatch:
    """Frozen, byte-bound evidence snapshot used for prompt construction."""

    event_ids: tuple[str, ...]
    rows: tuple
    digests: tuple[str, ...]
    _payloads: tuple
    _raws: tuple[bytes, ...]
    authorization: object = None

    def binding(self) -> dict[str, dict]:
        """Compact canonical binding from the frozen raw bytes."""
        return {
            event_id: {
                "payload_sha256": sha,
                "canonical_bytes": len(raw),
            }
            for event_id, sha, raw in zip(self.event_ids, self.digests, self._raws)
        }

    def verified_payloads(self) -> list[dict]:
        """Reject post-verification mutation, then decode only frozen bytes."""
        for payload, raw, digest in zip(self._payloads, self._raws, self.digests):
            if canonical_bytes(payload) != raw \
                    or _digest(raw.decode("utf-8")) != digest:
                raise ValueError("EVIDENCE_MUTATION_AFTER_VERIFICATION")
        return [json.loads(raw.decode("utf-8")) for raw in self._raws]


def _related_event_ids(payload) -> tuple[str, ...]:
    """Explicit, bounded relationship hints; never a text search."""
    values = []
    for path in _RELATED_PATHS:
        node = payload
        for part in path.split("."):
            node = node.get(part) if isinstance(node, dict) else None
        if isinstance(node, (list, tuple)):
            values.extend(str(value) for value in node if str(value))
    return tuple(sorted(set(values)))


def _text(value, limit: int = 400) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value).strip()[:limit]


def wazuh_level(payload: dict) -> int:
    """Original numeric Wazuh level, unchanged. Never inferred from the label."""
    rule = payload.get("rule") if isinstance(payload.get("rule"), dict) else {}
    severity = payload.get("severity") if isinstance(payload.get("severity"), dict) else {}
    for value in (rule.get("level"), severity.get("level"), payload.get("level")):
        if isinstance(value, bool):
            continue
        try:
            return int(value)
        except (TypeError, ValueError):
            continue
    return 0


def wazuh_severity(level) -> str:
    """Exact V2 display mapping: >=10 critical, >=7 high, >=4 medium, else low."""
    return _severity(level)


def analyzer_severity(level: int) -> dict:
    """Analyzer mapping; ``incident_analysis`` requires event_schema._label."""
    bounded = max(0, min(15, int(level)))
    return {"level": bounded, "label": event_schema._label(bounded)}


def severity_context(level: int) -> str:
    """Put both taxonomies in the model context; V2 display owns escalation."""
    return (f"Wazuh level {int(level)}; V2 display severity {wazuh_severity(level)}; "
            f"analyzer severity {analyzer_severity(level)['label']}; "
            "final priority = max(V2 display severity, AI severity)")


def severity_rank(label) -> int:
    return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(
        str(label or "").strip().lower(), 0)


def final_priority(wazuh_level_value, ai_severity) -> str:
    """Never lower than the original Wazuh severity."""
    original = wazuh_severity(wazuh_level_value)
    ai = str(ai_severity or "").strip().lower()
    if ai not in ("low", "medium", "high", "critical"):
        return original
    return ai if severity_rank(ai) > severity_rank(original) else original


def _analysis_provider(env=None):
    """Use only the explicit selector; no environment-based precedence."""
    return ai_provider.from_env(env)


def _selected_provider_name() -> str:
    """Read only the selector name for status; never read a credential value."""
    try:
        return ai_provider.selected_provider()
    except ai_provider.ProviderConfigError:
        return "invalid"


_STATUS_ERROR_CODES = frozenset({
    "PROVIDER_TIMEOUT", "PROVIDER_UNAVAILABLE", "PROVIDER_HTTP_ERROR",
    "PROVIDER_RESPONSE_OVERSIZE", "PROVIDER_EMPTY", "PROVIDER_ERROR",
})


def _status_error_code(value) -> str:
    """Map any provider failure to a fixed code; never return raw text."""
    code = _text(value, 64)
    mapped = ia._PROVIDER_ERROR_CODES.get(code.lower())
    if mapped:
        return mapped
    code = code.upper()
    return code if code in _STATUS_ERROR_CODES else "PROVIDER_ERROR"


def _read_provider_identity(provider) -> tuple[str, str, bool]:
    name = _text(getattr(provider, "provider", ""), 64) if provider is not None else ""
    model = _text(getattr(provider, "model", ""), 64) if provider is not None else ""
    offline = provider is not None and (
        isinstance(provider, OfflineProvider) or name.lower() == "offline")
    return name, model, offline


def provider_status_snapshot(*, provider=None, live_allowed=False,
                             selected=ai_provider.PROVIDER_OFFLINE,
                             authorized=None, verified=None, worker_present=True,
                             worker_running=False, processing=False, last_success_at=None,
                             last_failure_at=None, last_error_code=None,
                             fallback_active=False) -> dict:
    """Read-only state; verified requires explicit evidence, not a response alone."""
    authorized = bool(live_allowed if authorized is None else authorized)
    selected_name, _ = _redact_text(_text(selected, 64) or ai_provider.PROVIDER_OFFLINE)
    name, model, offline = _read_provider_identity(provider)
    selected_live = selected_name != ai_provider.PROVIDER_OFFLINE
    configured = (not offline and provider is not None) or (
        provider is None and selected_live and authorized and worker_present)
    if provider is not None:
        provider_name, provider_model = name or "unknown", model or "unknown"
    elif configured:
        provider_name, provider_model = selected_name, "none"
    else:
        provider_name, provider_model = "offline", "none"
    provider_name, _ = _redact_text(provider_name)
    provider_model, _ = _redact_text(provider_model)
    available = configured and not offline and provider is not None and bool(last_success_at)
    verified = bool(verified)
    live_inference_enabled = available
    code = _status_error_code(last_error_code) if last_error_code else None
    failure_after_success = bool(last_failure_at and last_success_at
                                 and last_failure_at > last_success_at)
    degraded = configured and bool(fallback_active or failure_after_success)
    failed = configured and bool(last_failure_at) and not bool(last_success_at)
    if not worker_present:
        mode = "disabled"
    elif offline or not configured:
        mode = "offline"
    elif processing:
        mode = "processing"
    elif degraded:
        mode = "degraded"
    elif failed:
        mode = "failed"
    elif available:
        mode = "available"
    else:
        mode = "configured"
    return {
        "provider_mode": mode,
        "provider_name": provider_name,
        "selected": selected_name,
        "configured": configured,
        "authorized": authorized,
        "enabled": live_inference_enabled,
        "available": available,
        "verified": verified,
        "live_inference_enabled": live_inference_enabled,
        "worker_running": bool(worker_running),
        "processing": bool(processing),
        "degraded": bool(degraded),
        "last_success_at": last_success_at,
        "last_failure_at": last_failure_at,
        "last_error_code": code,
        "fallback_active": bool(fallback_active),
    }


class _ObservedProvider:
    """Delegate one call and record only what the provider actually returned."""

    def __init__(self, worker, provider):
        self._worker = worker
        self._provider = provider
        self.provider = _text(getattr(provider, "provider", "unknown"), 64)
        self.model = _text(getattr(provider, "model", "unknown"), 64)

    def complete(self, system, user, *, timeout_s=None):
        try:
            result = self._provider.complete(system, user, timeout_s=timeout_s)
        except Exception:
            self._worker._record_provider_observation(
                None, configured=(self.provider, self.model))
            raise
        self._worker._record_provider_observation(
            result, configured=(self.provider, self.model))
        return result


def _source_type(groups) -> str:
    names = {str(g).lower() for g in (groups or [])}
    for hints, source_type in SOURCE_TYPE_HINTS:
        if names & set(hints):
            return source_type
    return "endpoint"


def _path_value(payload: dict, path: str):
    current = payload
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def _bounded_text(value, limit: int) -> tuple[str, bool]:
    text = str(value).strip()
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text, False
    return raw[:limit].decode("utf-8", "ignore"), True


def _redact_text(text: str) -> tuple[str, bool]:
    """Strip credential-shaped values; alert text is never trusted input."""
    redacted = _BEARER_RE.sub("Bearer [REDACTED]", text)
    redacted = _SENSITIVE_TEXT_RE.sub(
        lambda match: f"{match.group(1)}=[REDACTED]", redacted)
    return redacted, redacted != text


def _bounded_json_value(value, path: str, notes: list[str], *, depth: int = 0):
    """Safe JSON-like copy: bounded strings/lists/depth; no secret keys, no raw notes."""
    if isinstance(value, str):
        text, truncated = _bounded_text(value, MAX_PROJECTION_STRING)
        redacted, changed = _redact_text(text)
        if truncated:
            notes.append(f"truncated:{path}")
        if changed:
            notes.append(f"transformed:{path}:redacted")
        return redacted or None
    if depth >= MAX_PROJECTION_DEPTH:
        notes.append(f"dropped:{path}:depth")
        return None
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            name = _text(key, 128)
            child = f"{path}.{name or 'invalid'}"
            if not name or _SENSITIVE_KEY_RE.search(name):
                notes.append(f"dropped:{child}:sensitive")
                continue
            if len(out) >= MAX_PROJECTION_ITEMS:
                notes.append(f"truncated:{path}:items")
                break
            bounded = _bounded_json_value(item, child, notes, depth=depth + 1)
            if bounded is not None:
                out[name] = bounded
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for index, item in enumerate(value):
            if len(out) >= MAX_PROJECTION_ITEMS:
                notes.append(f"truncated:{path}:items")
                break
            bounded = _bounded_json_value(item, f"{path}[{index}]", notes, depth=depth + 1)
            if bounded is not None:
                out.append(bounded)
        return out
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            notes.append(f"dropped:{path}:nonfinite")
            return None
        return value
    notes.append(f"dropped:{path}:type")
    return None


def _provenance_value(value):
    if isinstance(value, str):
        return _bounded_text(value, MAX_PROVENANCE_VALUE)[0]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return _bounded_text(text, MAX_PROVENANCE_VALUE)[0]


def _add_provenance(items, event_id, source, path, value, kind, stamp, origin,
                    *, transformed=False, truncated=False) -> None:
    if origin not in ("observed", "normalized", "derived"):
        raise ValueError("invalid provenance origin")
    if len(items) >= MAX_PROVENANCE_ITEMS:
        return
    items.append({
        "id": "evd-" + _digest(f"{event_id}|{path}")[:16],
        "event_id": event_id,
        "source": source,
        "path": path,
        "value": _provenance_value(value),
        "kind": kind,
        "timestamp": stamp,
        "origin": origin,
        "transformed": bool(transformed),
        "truncated": bool(truncated),
    })


def _first_ti_row(enrichment) -> dict:
    if not isinstance(enrichment, dict):
        return {}
    for kind, indicators in enrichment.items():
        if not isinstance(indicators, dict):
            continue
        for indicator, result in indicators.items():
            if not isinstance(result, dict):
                continue
            for source, value in result.items():
                if not isinstance(value, dict):
                    continue
                row = {"indicator": str(indicator), "source": str(source)}
                for key in ("verdict", "status", "fetched_at", "timestamp", "score",
                            "malicious", "suspicious", "reports", "pulses", "country",
                            "reputation", "asn"):
                    if key in value:
                        row[key] = _bounded_text(str(value[key]), MAX_PROJECTION_STRING)[0]
                return row
    return {}


def _project_alert_context(payload: dict, event_id: str, stamp: str, norm: dict) -> dict:
    """Bounded, validated projection of one untrusted aegis.alert.v3 event."""
    notes: list[str] = []
    provenance: list[dict] = []

    def observed(path, kind="alert", origin="observed", *, transformed=False,
                 limit=MAX_PROJECTION_STRING):
        value = _path_value(payload, path)
        if value is None:
            return None
        if isinstance(value, (dict, list, tuple)):
            child_notes: list[str] = []
            bounded = _bounded_json_value(value, path, child_notes)
            notes.extend(child_notes)
            if bounded is not None:
                _add_provenance(provenance, event_id, "v2/ingest.jsonl", path,
                                bounded, kind, stamp, origin, transformed=transformed,
                                truncated=any(n.startswith(("truncated:", "dropped:"))
                                              for n in child_notes))
            return bounded
        if isinstance(value, bool):
            _add_provenance(provenance, event_id, "v2/ingest.jsonl", path, value,
                            kind, stamp, origin, transformed=transformed)
            return value
        if isinstance(value, (int, float)):
            if isinstance(value, float) and not math.isfinite(value):
                notes.append(f"dropped:{path}:nonfinite")
                return None
            _add_provenance(provenance, event_id, "v2/ingest.jsonl", path, value,
                            kind, stamp, origin, transformed=transformed)
            return value
        text, truncated = _bounded_text(value, limit)
        redacted, changed = _redact_text(text)
        if truncated:
            notes.append(f"truncated:{path}")
        if changed:
            notes.append(f"transformed:{path}:redacted")
        if not redacted:
            return None
        _add_provenance(provenance, event_id, "v2/ingest.jsonl", path, redacted, kind,
                        stamp, origin, transformed=transformed or changed,
                        truncated=truncated)
        return redacted

    record = {
        "schema": "aegis.alert.v3", "event_id": event_id, "timestamp": stamp,
        "origin": "wazuh", "kind": "alert",
    }
    required = ("schema", "event_id", "source")
    for path in required:
        value = _path_value(payload, path)
        if value is None or str(value).strip() == "":
            notes.append(f"missing:{path}")
    incident_key = observed("incident_key")
    source_at = observed("source")
    manager = observed("manager")
    forwarded_at = observed("forwarded_at")
    forwarded_utc = observed("timestamps.forwarded_utc")
    alert_utc = observed("timestamps.alert_utc") or observed("timestamps.alert")
    detection_latency = observed("timestamps.detection_latency_seconds")
    agent_name = observed("agent.name")
    agent_id = observed("agent.id")
    agent_ip = observed("agent.ip")
    asset_role = observed("asset.role", "asset")
    asset_criticality = observed("asset.criticality", "asset")
    asset_target_ip = observed("asset.target.ip", "asset")
    asset_source_ip = observed("asset.source.ip", "asset")
    asset_protected = observed("asset.protected", "asset")
    rule_id = observed("rule.id", "rule", limit=128)
    description = observed("rule.description", "rule", limit=4000)
    groups = observed("rule.groups", "rule")
    severity_label = observed("severity.label")
    full_log = observed("full_log", "alert", limit=4000)
    indicators = observed("indicators", "threat_intel")
    structured_data = observed("data", "network")
    enrichment = observed("enrichment", "threat_intel")
    correlation = observed("correlation", "history")
    response = observed("response", "history")
    red_team = observed("red_team", "alert")
    location = observed("location")
    raw_mitre = observed("mitre.technique_ids", "rule") or []
    tactics = observed("mitre.tactics", "rule") or []
    kill_chain = observed("mitre.kill_chain_stage", "rule")
    if isinstance(raw_mitre, str):
        raw_mitre = [raw_mitre]
    if isinstance(tactics, str):
        tactics = [tactics]
    if isinstance(raw_mitre, list) and any(
            not _TECHNIQUE_RE.fullmatch(str(t).strip()) for t in raw_mitre):
        notes.append("dropped:mitre.technique_ids:invalid")
    if not rule_id:
        notes.append("missing:rule.id")
    valid_mitre = [str(t).strip() for t in raw_mitre
                   if _TECHNIQUE_RE.fullmatch(str(t).strip())][:16]
    base_techniques = [t for t in valid_mitre if _BASE_TECHNIQUE_RE.fullmatch(t)]
    sub_techniques = [t for t in valid_mitre if not _BASE_TECHNIQUE_RE.fullmatch(t)]
    valid_tactics = [str(t).strip() for t in tactics
                     if str(t).strip() and len(str(t).strip()) <= 32][:16]

    network = {}
    for path, key, kind in (
        ("data.srcip", "src_ip", "network"), ("data.src_ip", "src_ip", "network"),
        ("data.source_ip", "src_ip", "network"), ("data.id.orig_h", "src_ip", "network"),
        ("data.dstip", "dst_ip", "network"), ("data.dst_ip", "dst_ip", "network"),
        ("data.destination_ip", "dst_ip", "network"), ("data.id.resp_h", "dst_ip", "network"),
        ("data.src_port", "src_port", "network"), ("data.id.orig_p", "src_port", "network"),
        ("data.dst_port", "dst_port", "network"), ("data.id.resp_p", "dst_port", "network"),
        ("data.proto", "protocol", "network"), ("data.protocol", "protocol", "network"),
        ("data.direction", "direction", "network"),
        ("data.network.direction", "network_direction", "network"),
        ("data.dstuser", "username", "network"), ("data.user", "username", "network"),
        ("data.username", "username", "network"), ("data.acct", "username", "network"),
    ):
        value = observed(path, kind)
        if value is not None:
            network[key] = value

    src_ip = network.get("src_ip") or norm.get("src_ip")
    dst_ip = network.get("dst_ip") or norm.get("dst_ip")
    username = network.get("username") or norm.get("username")
    host = agent_name if agent_name and agent_name != "unknown" else (
        norm.get("agent") if norm.get("agent") not in (None, "", "unknown") else "")
    for key, value, kind in (
        ("normalized.src_ip", src_ip, "network"),
        ("normalized.dst_ip", dst_ip, "network"),
        ("normalized.username", username, "network"),
        ("normalized.agent", host, "asset"),
    ):
        if value:
            _add_provenance(provenance, event_id, "data.normalize", key, value,
                            kind, stamp, "normalized", transformed=True)

    ti_row = _first_ti_row(enrichment)
    if ti_row:
        _add_provenance(provenance, event_id, "aegis.alert.v3/enrichment",
                        "enrichment.selected", ti_row, "threat_intel", stamp,
                        "normalized", transformed=True)

    for key, value in (
        ("schema", record.get("schema")), ("event_id", event_id),
        ("incident_key", incident_key), ("source", source_at), ("manager", manager),
        ("forwarded_at", forwarded_at), ("forwarded_utc", forwarded_utc),
        ("agent.name", agent_name), ("agent.id", agent_id), ("agent.ip", agent_ip),
        ("asset.role", asset_role), ("asset.criticality", asset_criticality),
        ("rule.id", rule_id), ("rule.description", description),
        ("severity.label", severity_label), ("full_log", full_log),
        ("src_ip", src_ip), ("dst_ip", dst_ip), ("username", username),
        ("src_port", network.get("src_port")), ("dst_port", network.get("dst_port")),
        ("protocol", network.get("protocol")), ("mitre.technique_ids", valid_mitre),
        ("correlation", correlation), ("response", response),
    ):
        if value is not None and value != "":
            record[key] = value
    for key in ("src_port", "dst_port"):
        if network.get(key) is not None:
            record[key] = network[key]
    if network.get("protocol") is not None:
        record["proto"] = network["protocol"]
    if ti_row:
        record["ti"] = ti_row
        if ti_row.get("status") in event_schema.ENRICH_STATES:
            record["enrichment_status"] = ti_row["status"]
    if valid_mitre:
        record["mitre_technique"] = valid_mitre

    rules = {}
    if rule_id:
        rules[rule_id] = {key: value for key, value in (
            ("id", rule_id), ("description", description), ("groups", groups),
            ("level", _path_value(payload, "rule.level")), ("severity_label", severity_label))
            if value is not None and value != ""}
    assets = {}
    asset_row = {key: value for key, value in (
        ("role", asset_role), ("criticality", asset_criticality),
        ("label", observed("asset.target.label", "asset")))
        if value is not None and value != "" and str(value).lower() != "unknown"}
    if asset_row:
        for name in (host, agent_ip, src_ip, dst_ip, asset_target_ip, asset_source_ip):
            if name and name != "unknown":
                assets[str(name)] = dict(asset_row)

    investigation_context = {
        "incident_key": incident_key, "source": source_at, "manager": manager,
        "forwarded_at": forwarded_at, "forwarded_utc": forwarded_utc,
        "alert_utc": alert_utc, "detection_latency_seconds": detection_latency,
        "agent_ip": agent_ip, "asset_protected": asset_protected,
        "network": network, "structured_data": structured_data,
        "mitre": {"tactics": valid_tactics, "techniques": valid_mitre,
                  "kill_chain_stage": kill_chain},
        "enrichment": enrichment, "indicators": indicators,
        "correlation": correlation, "response": response,
        "red_team": red_team, "location": location,
    }
    context_notes: list[str] = []
    investigation_context = _bounded_json_value(
        investigation_context, "investigation_context", context_notes) or {}
    notes.extend(context_notes)

    unique_notes = sorted(set(notes))
    preservation = {
        "complete": not unique_notes,
        "scope": "bounded aegis.alert.v3 projection",
        "truncated": [n for n in unique_notes if n.startswith("truncated:")],
        "transformed": [n for n in unique_notes if n.startswith("transformed:")],
        "dropped": [n for n in unique_notes if n.startswith("dropped:")],
        "missing": [n for n in unique_notes if n.startswith("missing:")],
        "provenance_items": len(provenance),
    }
    return {
        "record": record, "provenance": provenance, "preservation": preservation,
        "rules": rules, "assets": assets, "conflicts": (),
        "investigation_context": investigation_context,
        "limitations": unique_notes,
        "rule_id": rule_id or "unknown", "description": description,
        "severity_label": severity_label, "mitre": {
            "techniques": base_techniques, "sub_techniques": sub_techniques,
            "tactics": valid_tactics,
        },
    }


class AIQueue:
    """Durable, restart-recoverable job queue keyed by Wazuh event_id."""

    def __init__(self, root: str | Path):
        self.path = Path(root) / QUEUE_FILE
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Webhook and worker threads share this connection under ``_lock``.
        self._conn = sqlite3.connect(str(self.path), timeout=5.0,
                                     check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = FULL")
        self._conn.execute("PRAGMA busy_timeout = 5000")
        self._lock = threading.RLock()
        self._prepare()

    def _prepare(self) -> None:
        """Additive, idempotent v2 migration; historical rows stay ``unknown``."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "CREATE TABLE IF NOT EXISTS jobs ("
                    " event_id TEXT PRIMARY KEY,"
                    " payload_json TEXT NOT NULL,"
                    " payload_sha256 TEXT NOT NULL,"
                    " status TEXT NOT NULL,"
                    " attempts INTEGER NOT NULL DEFAULT 0,"
                    " run_after REAL NOT NULL,"
                    " lease_until REAL NOT NULL DEFAULT 0,"
                    " created_at TEXT NOT NULL,"
                    " updated_at TEXT NOT NULL,"
                    " level INTEGER NOT NULL,"
                    " severity TEXT NOT NULL,"
                    " incident_id TEXT,"
                    " analysis_id TEXT,"
                    " report_id TEXT,"
                    " final_priority TEXT,"
                    " verdict TEXT,"
                    " last_error TEXT"
                    ")")
                self._conn.execute(
                    "CREATE INDEX IF NOT EXISTS jobs_status_run_after"
                    " ON jobs(status, run_after)")
                existing = {row["name"] for row in self._conn.execute(
                    "PRAGMA table_info(jobs)")}
                for name, definition in QUEUE_PROVENANCE_COLUMNS:
                    if name not in existing:
                        self._conn.execute(
                            f"ALTER TABLE jobs ADD COLUMN {name} {definition}")
                self._conn.execute(f"PRAGMA user_version = {QUEUE_SCHEMA_VERSION}")
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def enqueue(self, payload: dict, *, provenance=None) -> bool:
        event_id = str(payload.get("event_id") or "").strip()
        if not event_id:
            return False
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False)
        digest = _digest(raw)
        # Only a verifier-produced binding may be synthetic; anything else is production.
        if isinstance(provenance, VerifiedProvenance) \
                and provenance.classification in (SYNTHETIC_VERIFIED, PRODUCTION, UNKNOWN) \
                and provenance.event_digest == digest:
            binding = provenance.as_row()
        else:
            binding = production_provenance(digest).as_row()
        level = wazuh_level(payload)
        with self._lock:
            # This lock is per process; the PRIMARY KEY enforces cross-process idempotency.
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO jobs"
                " (event_id, payload_json, payload_sha256, status, run_after,"
                "  created_at, updated_at, level, severity, classification,"
                "  dataset_id, descriptor_id, descriptor_version, fixture_path,"
                "  provenance_digest)"
                " VALUES (?,?,?,'pending',?,?,?,?,?,?,?,?,?,?,?)",
                (event_id, raw, digest, time.time(), _now(), _now(),
                 level, wazuh_severity(level), binding["classification"],
                 binding["dataset_id"], binding["descriptor_id"],
                 binding["descriptor_version"], binding["fixture_path"],
                 binding["provenance_digest"]))
            self._conn.commit()
            return cur.rowcount > 0

    def recover(self) -> int:
        """Interrupted ``processing`` jobs return to pending on every restart."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE jobs SET status='pending', lease_until=0, run_after=?,"
                " updated_at=? WHERE status='processing'",
                (time.time(), _now()))
            self._conn.commit()
            return cur.rowcount

    def claim(self, *, lease_s: float = LEASE_S):
        now = time.time()
        with self._lock:
            self._conn.execute(
                "UPDATE jobs SET status='pending', lease_until=0"
                " WHERE status='processing' AND lease_until > 0 AND lease_until < ?",
                (now,))
            # Scarce provider quota: severe alerts first, then oldest.
            row = self._conn.execute(
                "SELECT * FROM jobs WHERE status='pending' AND run_after <= ?"
                " ORDER BY level DESC, created_at, event_id LIMIT 1", (now,)).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "UPDATE jobs SET status='processing', attempts=attempts+1,"
                " lease_until=?, updated_at=? WHERE event_id=?",
                (now + lease_s, _now(), row["event_id"]))
            self._conn.commit()
            return self.get(row["event_id"])

    def get(self, event_id: str):
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM jobs WHERE event_id=?", (event_id,)).fetchone()
        if row is None:
            return None
        result = normalize_provenance_row(row)
        if result["classification"] == SYNTHETIC_VERIFIED \
                and result["provenance_digest"] != result["payload_sha256"]:
            result["classification"] = INVALID
        return result

    def get_batch(self, event_ids) -> list[dict]:
        """Normalize one bounded batch of durable rows; never skip a requested id."""
        ids = sorted({str(value) for value in event_ids if str(value)})
        if not ids:
            return []
        marks = ",".join("?" for _ in ids)
        with self._lock:
            found = {row["event_id"]: row for row in self._conn.execute(
                f"SELECT * FROM jobs WHERE event_id IN ({marks})", ids)}
        rows = []
        for event_id in ids:
            row = found.get(event_id)
            if row is None:
                raise ValueError("MISSING_RELATED_EVENT")
            try:
                payload = json.loads(row["payload_json"])
            except (TypeError, ValueError) as exc:
                raise ValueError("INVALID_RELATED_EVENT_JSON") from exc
            if not isinstance(payload, dict) \
                    or str(payload.get("event_id") or "") != event_id:
                raise ValueError("EVENT_ID_MISMATCH")
            if canonical_digest(payload) != str(row["payload_sha256"]):
                raise ValueError("PAYLOAD_DIGEST_MISMATCH")
            result = normalize_provenance_row(row)
            if result["classification"] == SYNTHETIC_VERIFIED \
                    and result["provenance_digest"] != result["payload_sha256"]:
                result["classification"] = INVALID
            rows.append(result)
        return rows

    def release(self, event_id: str, delay_s: float) -> None:
        """Return a claimed job to the queue without counting an attempt."""
        with self._lock:
            self._conn.execute(
                "UPDATE jobs SET status='pending', run_after=?, lease_until=0,"
                " attempts=MAX(0, attempts-1), last_error=?, updated_at=?"
                " WHERE event_id=?",
                (time.time() + max(0.0, float(delay_s)), QUOTA_ERROR,
                 _now(), event_id))
            self._conn.commit()

    def complete(self, event_id: str, **fields) -> None:
        allowed = {"status", "incident_id", "analysis_id", "report_id",
                   "final_priority", "verdict", "last_error"}
        sets = {k: v for k, v in fields.items() if k in allowed}
        if not sets:
            return
        sets["updated_at"] = _now()
        sets["lease_until"] = 0
        sql = ", ".join(f"{name}=?" for name in sets)
        with self._lock:
            self._conn.execute(f"UPDATE jobs SET {sql} WHERE event_id=?",
                               (*sets.values(), event_id))
            self._conn.commit()

    def fail(self, event_id: str, error: str, attempts: int, *,
             max_attempts: int = MAX_ATTEMPTS) -> str:
        status = "failed" if attempts >= max_attempts else "pending"
        delay = BACKOFF_S[min(max(0, attempts - 1), len(BACKOFF_S) - 1)]
        with self._lock:
            self._conn.execute(
                "UPDATE jobs SET status=?, run_after=?, lease_until=0,"
                " last_error=?, updated_at=? WHERE event_id=?",
                (status, time.time() + delay, _text(error, 500), _now(), event_id))
            self._conn.commit()
        return status

    def stats(self, max_attempts: int = MAX_ATTEMPTS) -> dict:
        with self._lock:
            rows = dict(self._conn.execute(
                "SELECT status, COUNT(*) FROM jobs GROUP BY status").fetchall())
            due = self._conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE status='pending'"
                " AND run_after <= ?", (time.time(),)).fetchone()[0]
            failed = self._conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE status='failed'"
                " AND attempts >= ?", (max_attempts,)).fetchone()[0]
        return {"total": sum(rows.values()), "by_status": rows,
                "due": due, "failed_after_retries": failed,
                "max_attempts": max_attempts,
                "path": str(self.path.relative_to(self.path.parent.parent))}

    def jobs(self, *, status: str = "", severity: str = "", limit: int = 50) -> list[dict]:
        clauses, args = [], []
        if status:
            clauses.append("status=?")
            args.append(status)
        if severity:
            clauses.append("severity=?")
            args.append(severity)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        args.append(max(1, min(int(limit or 50), 200)))
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_id, status, attempts, run_after, created_at,"
                " updated_at, level, severity, incident_id, analysis_id,"
                " report_id, final_priority, verdict, last_error, classification,"
                " dataset_id, descriptor_id, descriptor_version, fixture_path,"
                " provenance_digest FROM jobs"
                + where + " ORDER BY created_at DESC, event_id DESC LIMIT ?",
                args).fetchall()
        return [dict(row) for row in rows]


def _provenance_conflict(delivery_row, job_row) -> bool:
    """Compare the durable outbox binding with the durable job binding."""
    keys = ("classification", "dataset_id", "descriptor_id",
            "descriptor_version", "fixture_path", "provenance_digest")
    left = normalize_provenance_row(delivery_row)
    right = normalize_provenance_row(job_row)
    return any((left.get(key) or "") != (right.get(key) or "") for key in keys)


class AIL1Worker:
    """Background L1 analyst; no request thread waits for a provider call."""

    def __init__(self, service, reader: DataReader | None = None, *, provider=None,
                 live_allowed: bool = False, poll_s: float = 1.0,
                 max_attempts: int = MAX_ATTEMPTS, timeout_s: float | None = None,
                 provenance_verifier=None, allow_production: bool = False):
        self.service = service
        self.reader = reader or DataReader(service.data)
        self.root = Path(service.v2_root)
        self.queue = AIQueue(self.root)
        self.provider = provider
        self.live_allowed = bool(live_allowed)
        self.provenance_verifier = provenance_verifier
        self.allow_production = bool(allow_production)
        self.poll_s = max(0.05, float(poll_s))
        self.max_attempts = int(max_attempts)
        self.timeout_s = timeout_s
        self._provider_error: str | None = None
        self._state_lock = threading.Lock()
        self._job_lock = threading.Lock()
        self._processing = False
        self._last_success_at: str | None = None
        self._verified_at: str | None = None
        self._last_failure_at: str | None = None
        self._last_error_code: str | None = None
        self._fallback_active = False
        self._observed_identity = ("unknown", "unknown")
        self._pause_until = 0.0
        self._quota_hit = False
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None

    # -- lifecycle ------------------------------------------------------------
    def start(self) -> None:
        self.queue.recover()
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="aegis-v2-ai-l1", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def close(self) -> None:
        self.stop()
        self.queue.close()

    def _analysis_store(self) -> ia.AnalysisStore:
        """Open per call: sqlite connections belong to the calling thread."""
        return ia.AnalysisStore(self.root / ANALYSIS_FILE,
                                audit_path=self.root / ANALYSIS_AUDIT_FILE)

    def _run(self) -> None:
        while not self._stop.is_set():
            pause = self._pause_until - time.monotonic()
            if pause > 0:
                self._stop.wait(min(60.0, pause))
                continue
            try:
                processed = self.process_once()
            except Exception as exc:  # loop must never die on one bad job
                processed = {"error": type(exc).__name__}
            if not processed:
                self._wake.wait(self.poll_s)
                self._wake.clear()

    # -- public API -----------------------------------------------------------
    def enqueue(self, payload: dict, *, provenance=None) -> bool:
        queued = self.queue.enqueue(payload, provenance=provenance)
        if queued:
            self._wake.set()
        return queued

    @staticmethod
    def _payload_digest(payload: dict) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False)
        return _digest(raw)

    @property
    def delivery(self):
        return getattr(self.service, "delivery", None)

    def delivery_summary(self) -> dict:
        store = self.delivery
        return store.summary() if store is not None else {"by_status": {},
                                                          "accepted_alerts": 0}

    def deliver(self, payload: dict, *, provenance=None) -> bool:
        """Queue one accepted alert; payload metadata never grants synthetic trust."""
        event_id = str(payload.get("event_id") or "").strip()
        store = self.delivery
        binding = provenance if isinstance(provenance, VerifiedProvenance) else None
        if store is None:
            return self.enqueue(payload, provenance=binding)
        try:
            self.queue.enqueue(payload, provenance=binding)
            store.mark_queued(event_id, job_id=event_id)
            self._wake.set()
            return True
        except Exception:
            store.mark_failed(event_id, "ENQUEUE_UNAVAILABLE")
            return False

    def _delivery_payload(self, event_id: str, digest: str) -> dict | None:
        for row in tail_rows(self.root / "ingest.jsonl", 4 << 20, limit=5000):
            if str(row.get("event_id") or "") != event_id:
                continue
            if self._payload_digest(row) == digest:
                return row
        return None

    def _verify_binding(self, row, payload: dict) -> tuple[bool, str]:
        """Re-verify a durable synthetic binding before reconciliation adopts it."""
        normalized = normalize_provenance_row(row)
        if normalized["classification"] in (INVALID, MIXED):
            return False, "provenance_invalid"
        if normalized["classification"] != SYNTHETIC_VERIFIED:
            return True, ""
        if self.provenance_verifier is None:
            return False, "verifier_unavailable"
        try:
            proof = self.provenance_verifier.verify_event(payload).as_row()
        except ProvenanceError as exc:
            return False, exc.code.lower()
        except Exception:
            return False, "provenance_error"
        keys = ("classification", "dataset_id", "descriptor_id",
                "descriptor_version", "fixture_path", "provenance_digest")
        if any(normalized[key] != proof[key] for key in keys):
            return False, "provenance_mismatch"
        return True, ""

    def reconcile(self, limit: int = 25) -> dict:
        """Bounded, idempotent repair of accepted alerts without a valid job."""
        store = self.delivery
        if store is None:
            return {"processed": 0, "adopted": 0, "enqueued": 0,
                    "skipped_active": 0, "skipped_completed": 0,
                    "conflicts": 0, "failed": 0}
        limit = max(1, min(int(limit or 25), 100))
        outcome = {"processed": 0, "adopted": 0, "enqueued": 0,
                   "skipped_active": 0, "skipped_completed": 0,
                   "conflicts": 0, "failed": 0}
        for payload in tail_rows(self.root / "ingest.jsonl", 4 << 20,
                                 limit=max(200, limit * 10)):
            event_id = str(payload.get("event_id") or "").strip()
            if not event_id or store.get(event_id) is not None:
                continue
            store.accept(event_id, payload.get("incident_key"),
                         self._payload_digest(payload))
            outcome["adopted"] += 1
            if outcome["adopted"] >= limit:
                break
        for row in store.due(limit):
            event_id = row["event_id"]
            digest = row["payload_sha256"]
            outcome["processed"] += 1
            store.audit(event_id, "reconcile_attempt", "due")
            job = self.queue.get(event_id)
            if job is not None:
                if job["payload_sha256"] != digest:
                    store.mark_failed(event_id, "PAYLOAD_CONFLICT", permanent=True)
                    store.audit(event_id, "reconcile_conflict", "job_hash_mismatch")
                    outcome["conflicts"] += 1
                    continue
                if _provenance_conflict(row, job):
                    store.mark_failed(event_id, "PROVENANCE_CONFLICT", permanent=True)
                    store.audit(event_id, "reconcile_conflict", "provenance_mismatch")
                    outcome["conflicts"] += 1
                    continue
                try:
                    job_payload = json.loads(job["payload_json"])
                except (TypeError, ValueError):
                    job_payload = None
                verified, detail = self._verify_binding(
                    job, job_payload) if job_payload is not None else (False, "payload_missing")
                if not verified:
                    store.mark_failed(event_id, "PROVENANCE_CONFLICT", permanent=True)
                    store.audit(event_id, "reconcile_conflict", detail)
                    outcome["conflicts"] += 1
                    continue
                job_status = job["status"]
                if job_status in ("completed", "completed_with_review",
                                  "completed_with_fallback"):
                    store.mark_completed(event_id)
                    store.audit(event_id, "reconcile_skip_completed", "job_present")
                    outcome["skipped_completed"] += 1
                elif job_status == "failed":
                    store.mark_failed(event_id, "PROCESSING_FAILED", permanent=True)
                    store.audit(event_id, "reconcile_failed", "job_failed")
                    outcome["failed"] += 1
                else:
                    if job_status == "processing":
                        store.mark_processing(event_id)
                    else:
                        store.mark_queued(event_id, job_id=event_id)
                    store.audit(event_id, "reconcile_skip_active", job_status)
                    outcome["skipped_active"] += 1
                continue
            payload = self._delivery_payload(event_id, digest)
            if payload is None:
                store.mark_failed(event_id, "PAYLOAD_UNAVAILABLE", permanent=True)
                store.audit(event_id, "reconcile_failed", "payload_missing")
                outcome["failed"] += 1
                continue
            try:
                verified, detail = self._verify_binding(row, payload)
                if not verified:
                    store.mark_failed(event_id, "PROVENANCE_CONFLICT", permanent=True)
                    store.audit(event_id, "reconcile_conflict", detail)
                    outcome["conflicts"] += 1
                    continue
                binding = VerifiedProvenance.from_row(row)
                created = self.queue.enqueue(payload, provenance=binding)
                current = self.queue.get(event_id)
                if current is not None and current["payload_sha256"] == digest:
                    store.mark_queued(event_id, job_id=event_id)
                    store.audit(event_id, "reconcile_enqueued",
                                "new_job" if created else "job_already_present")
                    if created:
                        outcome["enqueued"] += 1
                    else:
                        outcome["skipped_active"] += 1
                else:
                    store.mark_failed(event_id, "ENQUEUE_UNAVAILABLE")
                    store.audit(event_id, "reconcile_failed", "enqueue_noop")
                    outcome["failed"] += 1
            except Exception:
                store.mark_failed(event_id, "ENQUEUE_UNAVAILABLE")
                store.audit(event_id, "reconcile_failed", "exception")
                outcome["failed"] += 1
        return outcome

    def provider_status(self) -> dict:
        with self._state_lock:
            return provider_status_snapshot(
                provider=self.provider, live_allowed=self.live_allowed,
                selected=_selected_provider_name(),
                authorized=self.live_allowed, verified=bool(self._verified_at),
                worker_present=True,
                worker_running=bool(self._thread and self._thread.is_alive()),
                processing=self._processing, last_success_at=self._last_success_at,
                last_failure_at=self._last_failure_at,
                last_error_code=self._last_error_code,
                fallback_active=self._fallback_active)

    def status(self) -> dict:
        snapshot = self.provider_status()
        with self._analysis_store() as store:
            analysis = store.stats()
        _, model, _ = _read_provider_identity(self.provider)
        model, _ = _redact_text(model or self._observed_identity[1])
        snapshot.update({
            "queue": self.queue.stats(self.max_attempts),
            "analysis": analysis,
            "provider": {"provider": snapshot["provider_name"],
                         "model": model or "none"},
            "provider_error": self._provider_error,
            "policy": {
                "report_threshold": "high, critical",
                "final_priority": "max(original Wazuh severity, AI severity)",
                "report_status": "pending_l2",
                "severity_mapping": "original Wazuh level preserved; V2 display canonical; analyzer label per event_schema._label",
                "human_approval": False,
                "l2_accepted": False,
                "automated_response": False,
            },
        })
        snapshot["delivery"] = self.delivery_summary()
        return snapshot

    def jobs(self, *, status: str = "", severity: str = "", limit: int = 50) -> list[dict]:
        return self.queue.jobs(status=status, severity=severity, limit=limit)

    def reports(self, *, limit: int = 50) -> list[dict]:
        rows = [r for r in self.service.store.read(si.REPORT_FILE)
                if str(r.get("created_by") or "").startswith("ai:")]
        return list(reversed(rows))[:max(1, min(int(limit or 50), 200))]

    def process_once(self):
        with self._job_lock:
            job = self.queue.claim()
            if job is None:
                return None
            event_id = job["event_id"]
            store = self.delivery
            if store is not None:
                store.mark_processing(event_id)
            try:
                result = self._process_job(job)
            except Exception as exc:
                status = self.queue.fail(event_id, f"{type(exc).__name__}: processing failed",
                                         int(job["attempts"] or 0),
                                         max_attempts=self.max_attempts)
                if store is not None:
                    store.mark_failed(event_id, "PROCESSING_FAILED",
                                      permanent=status == "failed")
                return {"event_id": event_id, "status": status,
                        "error": type(exc).__name__, "attempts": int(job["attempts"] or 0)}
            return result

    def _verified_batch(self, job: dict, config=None) -> _EvidenceBatch:
        """Resolve, authorize and freeze the only evidence batch prompt may use."""
        config = config or config_from_env()
        primary_id = str(job["event_id"])
        try:
            primary_payload = json.loads(job["payload_json"])
        except (TypeError, ValueError) as exc:
            raise ValueError("INVALID_PRIMARY_EVENT_JSON") from exc
        if not isinstance(primary_payload, dict) \
                or str(primary_payload.get("event_id") or "") != primary_id:
            raise ValueError("EVENT_ID_MISMATCH")
        related_ids = _related_event_ids(primary_payload)
        if len(related_ids) > max(0, config.bounded().max_events - 1):
            raise ValueError("RELATED_EVENT_LIMIT_EXCEEDED")
        ids = tuple(sorted({primary_id, *related_ids}))
        rows = self.queue.get_batch(ids)
        payloads = [json.loads(row["payload_json"]) for row in rows]
        raws = tuple(canonical_bytes(payload) for payload in payloads)
        digests = tuple(_digest(raw.decode("utf-8")) for raw in raws)
        for row, digest in zip(rows, digests):
            if digest != str(row["payload_sha256"]):
                raise ValueError("PAYLOAD_DIGEST_MISMATCH")
            if row["classification"] == SYNTHETIC_VERIFIED \
                    and row["provenance_digest"] != digest:
                raise ValueError("PROVENANCE_DIGEST_MISMATCH")
        result = self._authorize_provider(rows, payloads)
        authorized, reasons = result[0], result[1]
        descriptor = result[2] if len(result) > 2 else None
        if not authorized or not isinstance(descriptor, ai_provider.ProviderDescriptor):
            raise ValueError(reasons[0] if reasons else "PROVIDER_UNAUTHORIZED")
        batch = _EvidenceBatch(tuple(row["event_id"] for row in rows), tuple(rows),
                               digests, tuple(payloads), raws,
                               authorization=descriptor)
        return batch

    def _authorize_provider(self, rows, payloads
                            ) -> tuple[bool, tuple[str, ...], object | None]:
        """Fail-closed gate; returns one immutable per-job descriptor."""
        reasons = []
        try:
            descriptor = ai_provider.resolve_provider_descriptor(
                live_allowed=self.live_allowed)
        except Exception:
            descriptor = None
            reasons.append("PROVIDER_CONFIG_INVALID")
        if descriptor is None:
            return False, tuple(dict.fromkeys(reasons)), None
        if descriptor.live_allowed is not True:
            reasons.append("LIVE_NOT_ALLOWED")
        if descriptor.provider != ai_provider.PROVIDER_GEMINI:
            reasons.append("PROVIDER_NOT_GEMINI")
        if descriptor.model not in ai_provider.GEMINI_MODELS:
            reasons.append("MODEL_NOT_ALLOWED")
        if self.provider is not None and not ai_provider.verify_trusted_provider(
                self.provider, descriptor):
            reasons.append("PROVIDER_IDENTITY_MISMATCH")
        if self.provenance_verifier is None:
            reasons.append("PROVENANCE_UNAVAILABLE")
        else:
            try:
                verified = self.provenance_verifier.verify_batch(payloads)
                for row, proof in zip(rows, verified):
                    expected = normalize_provenance_row(row)
                    classification = expected["classification"]
                    # Live model calls on real alerts are an explicit opt-in;
                    # synthetic datasets keep their exact-match requirement.
                    if classification == SYNTHETIC_VERIFIED:
                        pass
                    elif classification == PRODUCTION and self.allow_production:
                        pass
                    else:
                        reasons.append("DATASET_UNVERIFIED")
                        continue
                    if any(expected[key] != value for key, value in proof.as_row().items()
                           if key in ("classification", "dataset_id", "descriptor_id",
                                      "descriptor_version", "fixture_path",
                                      "provenance_digest")):
                        reasons.append("PROVENANCE_MISMATCH")
            except ProvenanceError as exc:
                reasons.append(exc.code)
            except Exception:
                reasons.append("PROVENANCE_ERROR")
        reasons = tuple(dict.fromkeys(reasons))
        if not reasons:
            return True, (), descriptor
        return False, reasons, None

    # -- analysis -------------------------------------------------------------
    def _record_provider_observation(self, result, *, configured) -> None:
        """Record a completed provider call only; no exception text is retained."""
        stamp = _now()
        name, _ = _redact_text(_text(configured[0], 64))
        model, _ = _redact_text(_text(configured[1], 64))
        with self._state_lock:
            self._observed_identity = (name, model)
            if result is None:
                self._last_failure_at = stamp
                self._last_error_code = "PROVIDER_ERROR"
                self._fallback_active = False
                return
            direct = (_text(getattr(result, "provider", ""), 64) == configured[0]
                      and _text(getattr(result, "model", ""), 64) == configured[1])
            if bool(getattr(result, "ok", False)):
                self._last_success_at = stamp
                if direct:
                    self._verified_at = stamp
                self._fallback_active = not direct
                self._pause_until = 0.0
                if self._provider_error and QUOTA_ERROR in self._provider_error:
                    self._provider_error = None
            else:
                self._last_failure_at = stamp
                self._last_error_code = _status_error_code(
                    getattr(result, "error", None) or "PROVIDER_ERROR")
                self._fallback_active = not direct
                if getattr(result, "error", None) == "http_error" \
                        and getattr(result, "http_status", None) == 429:
                    # Daily/burst quota: pause instead of burning queued jobs
                    # through fallback reports; the job is released, untouched.
                    delay = getattr(result, "retry_after_s", None) or 900.0
                    self._pause_until = time.monotonic() + delay
                    self._quota_hit = True
                    self._provider_error = (
                        f"{QUOTA_ERROR}: provider paused until "
                        + time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                        time.gmtime(time.time() + delay)))

    def _provider(self, descriptor=None):
        """Resolve a provider for one explicit authorization; no live fallback.

        There is deliberately no worker-wide descriptor: omission is offline.
        """
        if not isinstance(descriptor, ai_provider.ProviderDescriptor) \
                or descriptor.live_allowed is not True \
                or descriptor.provider != ai_provider.PROVIDER_GEMINI:
            return OfflineProvider()
        if self.provider is None:
            try:
                self.provider = ai_provider.provider_from_descriptor(descriptor)
            except Exception as exc:
                self._provider_error = f"{type(exc).__name__}: provider unavailable"
                self._record_provider_observation(None, configured=("offline", "none"))
                return OfflineProvider()
        if not ai_provider.verify_trusted_provider(self.provider, descriptor):
            self._provider_error = "PROVIDER_IDENTITY_MISMATCH: provider authorization denied"
            self._record_provider_observation(None, configured=("offline", "none"))
            return OfflineProvider()
        return self.provider

    @staticmethod
    def _validate_derived(batch: _EvidenceBatch, incident, evidence) -> dict:
        """Reject derived incident/evidence that no longer matches the frozen batch.

        Membership is compared by event id (order-independent). Every event's
        full analysis projection is re-derived and checked against its bound
        digest, so ``stage``, ``raw_excerpt`` and any future analysis field
        cannot be substituted. Returns the complete binding for the prompt.
        """
        expected = batch.binding()
        if not isinstance(incident, dict):
            raise ValueError("EVIDENCE_BINDING_MISMATCH")
        refs = incident.get("events")
        if not isinstance(refs, list):
            raise ValueError("EVIDENCE_BINDING_MISMATCH")
        refs_by_id = {}
        for ref in refs:
            event_id = ref.get("event_id") if isinstance(ref, dict) else None
            values = expected.get(event_id)
            if values is None or event_id in refs_by_id \
                    or ref.get("payload_sha256") != values["payload_sha256"] \
                    or ref.get("canonical_bytes") != values["canonical_bytes"]:
                raise ValueError("EVIDENCE_BINDING_MISMATCH")
            refs_by_id[event_id] = ref
        if set(refs_by_id) != set(expected):
            raise ValueError("EVIDENCE_BINDING_MISMATCH")
        if isinstance(evidence, dict):
            rows = list(evidence.values())
        elif isinstance(evidence, list):
            rows = evidence
        else:
            raise ValueError("EVIDENCE_BINDING_MISMATCH")
        evidence_by_id = {}
        for row in rows:
            event_id = row.get("event_id") if isinstance(row, dict) else None
            if event_id is None or event_id in evidence_by_id \
                    or event_id not in expected:
                raise ValueError("EVIDENCE_BINDING_MISMATCH")
            evidence_by_id[event_id] = row
        if set(evidence_by_id) != set(expected):
            raise ValueError("EVIDENCE_BINDING_MISMATCH")
        for event_id, values in expected.items():
            ref = refs_by_id[event_id]
            row = evidence_by_id[event_id]
            if row.get("payload_sha256") != values["payload_sha256"] \
                    or row.get("canonical_bytes") != values["canonical_bytes"]:
                raise ValueError("EVIDENCE_BINDING_MISMATCH")
            digest = ia.analysis_event_digest(ref, row)
            if ref.get("analysis_sha256") != digest:
                raise ValueError("EVIDENCE_BINDING_MISMATCH")
            values["analysis_sha256"] = digest
        return expected

    @staticmethod
    def _fallback_envelope(incident: dict, code: str) -> dict:
        analysis_id = "ana-l1-" + _digest(incident["incident_id"] + "|" + code)[:16]
        analysis = ia.fallback_analysis(
            incident=incident, analysis_id=analysis_id, code=code, now=_now())
        return {
            "schema": ia.ANALYSIS_SCHEMA, "analysis_id": analysis_id,
            "incident_id": incident["incident_id"], "event_id": analysis["event_id"],
            "decision": "review", "model_verdict": "review",
            "verdict_source": "fallback", "analysis": analysis,
            "platform": {
                "severity": incident["severity"], "severity_agreement": False,
                "observed_facts": [], "inferences": [], "missing_evidence": [code],
                "mitre_interpretation": [],
                "recommended_investigation": list(analysis.get("investigation_steps") or []),
                "safety_flags": ["L1_FALLBACK"], "approval_required": True,
                "executable": False,
            },
            "gate": {"result": "fallback", "reasons": [code], "checks": [],
                     "downgraded_from": None, "notes": []},
            "provenance": {"provider": "fallback", "model": "none",
                           "error": code, "fallback": True},
        }

    @staticmethod
    def _analysis_input(payload: dict, job: dict, *, rows=None, config=None,
                        stamp: str | None = None):
        event_id = str(job["event_id"])
        config = config or config_from_env()
        binding_sources = list(rows) if rows is not None else [payload]
        binding = {
            str(item["event_id"]): {
                "payload_sha256": canonical_digest(item),
                "canonical_bytes": len(canonical_bytes(item)),
            } for item in binding_sources
            if isinstance(item, dict) and isinstance(item.get("event_id"), str)
            and item["event_id"]
        }
        correlation = build_correlation(
            rows if rows is not None else [payload], event_id,
            primary_payload=payload, primary_hash=job["payload_sha256"],
            config=config)
        primary_row = next((row for row in correlation["events"]
                            if row["event_id"] == event_id), None)
        if primary_row is None:
            raise ValueError("primary event is missing from correlation")
        stamp = stamp or primary_row["timestamp"]
        level = wazuh_level(payload)
        analysis_level = max(0, min(15, level))
        norm = normalize(payload, "v2/ingest.jsonl")
        projection = _project_alert_context(payload, event_id, stamp, norm)
        record = dict(projection["record"])
        groups = record.get("rule.groups") or []
        rule_id = projection["rule_id"]
        description = projection["description"] or "Wazuh alert"
        agent = norm.get("agent")
        host = agent if agent and agent != "unknown" else ""
        indicators = norm.get("indicators") or {}
        indicator_values = [str(v) for kind in ("ip", "domain", "hash")
                            for v in (indicators.get(kind) or []) if v][:20]
        subjects = {
            "hosts": [host] if host else [],
            "accounts": [norm["username"]] if norm.get("username") else [],
            "indicators": indicator_values,
        }
        subject = "|".join([f"hostname={host}" if host else "", f"event_id={event_id}",
                            f"src_ip={norm['src_ip']}" if norm.get("src_ip") else ""]).strip("|")

        record.update({
            "level": analysis_level, "detection_rule_id": rule_id,
            "hostname": host or None, "username": norm.get("username"),
        })
        record = {k: v for k, v in record.items() if v is not None}
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        event = event_schema.Normalizer().normalize(
            record, source_type=_source_type(groups), event_type="alert",
            raw_ref={"file": "triage-data/v2/ingest.jsonl", "length": len(raw.encode("utf-8"))},
            source={"product": "wazuh", "instance": _text(payload.get("manager"), 128) or None,
                    "agent_id": _text((payload.get("agent") or {}).get("id"), 64) or None,
                    "agent_name": host or None})
        if event is None:
            raise ValueError("Wazuh alert could not be normalized to aegis.event.v1")
        event["stage"] = "detection"
        event["payload_sha256"] = job["payload_sha256"]
        event["canonical_bytes"] = binding.get(event_id, {}).get("canonical_bytes")
        event["evidence_provenance"] = projection["provenance"]
        event["investigation_context"] = projection["investigation_context"]
        event["investigation_limitations"] = projection["limitations"]
        event["evidence_preservation"] = projection["preservation"]

        def union(*groups):
            return sorted({value for group in groups for value in (group or [])
                           if isinstance(value, str) and value})

        evidence = [event]
        rules = dict(projection["rules"])
        assets = dict(projection["assets"])
        conflicts = list(projection["conflicts"])
        provenance_rows = list(projection["provenance"])
        limitations = list(projection["limitations"])
        preservations = [projection["preservation"]]
        for related in correlation["events"]:
            if related["event_id"] == event_id:
                continue
            nested_incident, nested_evidence, _ = AIL1Worker._analysis_input(
                related["payload"],
                {"event_id": related["event_id"],
                 "payload_sha256": related["payload_sha256"]},
                rows=[related["payload"]], config=config,
                stamp=related["timestamp"])
            nested_context = nested_incident.get("analysis_context") or {}
            rules.update(nested_context.get("rules") or {})
            assets.update(nested_context.get("assets") or {})
            conflicts.extend(nested_context.get("conflicts") or ())
            provenance_rows.extend(nested_incident.get("evidence_provenance") or [])
            limitations.extend(nested_incident.get("investigation_limitations") or [])
            preservations.append(nested_incident.get("evidence_preservation") or {})
            evidence.extend(nested_evidence)

        timeline_ids = [row["event_id"] for row in correlation["timeline"]]
        evidence_by_id = {row["event_id"]: row for row in evidence}
        evidence = [evidence_by_id[eid] for eid in timeline_ids
                    if eid in evidence_by_id]
        multi_event = len(timeline_ids) > 1
        if multi_event:
            limitations.extend(correlation["investigation_gaps"])
        limitations = sorted(set(limitations))
        preservation = dict(projection["preservation"])
        preservation["complete"] = bool(correlation["evidence_preserved"]) and all(
            row.get("complete") is not False for row in preservations)
        preservation["scope"] = ("bounded multi-event aegis.alert.v3 projection"
                                 if multi_event else "bounded aegis.alert.v3 projection")
        for key in ("truncated", "transformed", "dropped", "missing"):
            preservation[key] = union(
                preservation.get(key),
                *[row.get(key) for row in preservations[1:]])
        preservation["provenance_items"] = len(provenance_rows)
        preservation = {"verified_payload_binding": binding, **preservation}
        for row in evidence:
            row["evidence_preservation"] = {
                "verified_payload_binding": binding,
                **dict(row.get("evidence_preservation") or {}),
            }

        public = public_correlation(correlation)
        correlation_context = {**public, "primary_alert": projection["record"]}
        investigation_context = dict(projection["investigation_context"])
        investigation_context["multi_event_correlation"] = correlation_context
        investigation_context["correlation_semantics"] = correlation["relationship_semantics"]
        investigation_context["correlation_guidance"] = [
            "A source incident_key is a grouping label, not confirmed incident identity.",
            "Timeline order and shared fields do not prove causality.",
            "Attack sequence entries are hypotheses tied to supporting event ids.",
            "Separate observed facts, evidence-supported relationships, possible "
            "relationships, hypotheses and investigation gaps.",
        ]
        investigation_context["primary_event_id"] = event_id
        investigation_context["related_event_ids"] = correlation["related_event_ids"]
        for row in evidence:
            if row["event_id"] not in {timeline_ids[0], event_id}:
                continue
            context = dict(row.get("investigation_context") or {})
            context["multi_event_correlation"] = correlation_context
            context["correlation_semantics"] = correlation["relationship_semantics"]
            context["correlation_guidance"] = investigation_context["correlation_guidance"]
            context["primary_event_id"] = event_id
            context["related_event_ids"] = correlation["related_event_ids"]
            row["investigation_context"] = context

        incident_id = "inc-" + _digest(
            "v2-l1|" + "|".join(sorted(timeline_ids)))[:16]
        severity = analyzer_severity(level)
        source_key = correlation["incident_key"] or incident_id
        correlation_key = (f"v2-l1|{source_key}" if correlation["incident_key"]
                           else "v2-l1|" + "|".join(sorted(timeline_ids)))
        mitre_base = sorted({tech for row in correlation["timeline"]
                             for tech in row["mitre"]
                             if re.fullmatch(r"T\d{4}", tech)})
        impact = {
            "hosts": union(subjects.get("hosts"), correlation["affected_assets"]),
            "accounts": union(subjects.get("accounts"), correlation["affected_accounts"]),
            "indicators": union(subjects.get("indicators")),
        }
        refs = [{
            "event_id": row["event_id"], "timestamp": row["ts"],
            "stage": "detection", "stage_what": row["description"],
            "rule_id": row["rule_id"], "source": row["source_product"] or "wazuh",
            "event_type": "alert",
            "level": max(0, min(15, int(row["level"] or 0))),
            "offset_s": row["offset_s"],
            "payload_sha256": next(item["payload_sha256"] for item in correlation["events"]
                                   if item["event_id"] == row["event_id"]),
            "canonical_bytes": binding.get(row["event_id"], {}).get("canonical_bytes"),
        } for row in correlation["timeline"]]
        evidence_by_id = {row["event_id"]: row for row in evidence}
        for ref in refs:
            event = evidence_by_id.get(ref["event_id"])
            if event is None:
                raise ValueError("EVIDENCE_BINDING_MISMATCH")
            values = binding.get(ref["event_id"])
            if values is None:
                continue
            ref["analysis_sha256"] = ia.analysis_event_digest(ref, event)
            # Same dict object is already referenced by the preservation blocks,
            # so the injected binding carries the analysis digest too.
            values["analysis_sha256"] = ref["analysis_sha256"]
        incident = {
            "schema": "aegis.incident.v1", "incident_id": incident_id,
            "incident_key": source_key, "source_incident_key": correlation["incident_key"],
            "correlation_key": correlation_key,
            "correlation_key_semantics": (
                "Analysis grouping scope only; not confirmed incident identity or causality."),
            "chain_id": "wazuh-l1",
            "title": description, "status": "new", "severity": severity,
            "severity_aggregation_rule": severity_context(level),
            "first_seen": correlation["timeline"][0]["ts"],
            "last_seen": correlation["timeline"][-1]["ts"],
            "duration_s": correlation["timeline"][-1]["offset_s"],
            "subject": subject, "subjects": impact,
            "sources": union([row["source_product"] for row in correlation["timeline"]]),
            "mitre": {"techniques": mitre_base,
                      "tactics": projection["mitre"]["tactics"]},
            "stages": [
                {"name": "detection", "what": description, "tactic": "Detection"},
                {"name": "ai_l1_review", "what": "Automated L1 analysis",
                 "tactic": "Triage"},
            ],
            "events": refs, "contributing_event_ids": timeline_ids,
            "timeline": [{
                **row, "stage": "detection", "what": row["description"],
                "event_type": "alert",
            } for row in correlation["timeline"]],
            "evidence_preserved": preservation["complete"],
            "evidence_preservation": preservation,
            "evidence_provenance": provenance_rows,
            "investigation_context": investigation_context,
            "investigation_limitations": limitations,
            "analysis_context": {"rules": rules, "assets": assets,
                                 "conflicts": conflicts},
        }
        incident.update({
            "primary_event_id": event_id,
            "related_event_ids": correlation["related_event_ids"],
            "correlation_summary": correlation["correlation_summary"],
            "confirmed_relationships": correlation["confirmed_relationships"],
            "suspected_relationships": correlation["suspected_relationships"],
            "strong_evidence_relationships": correlation["strong_evidence_relationships"],
            "possible_relationships": correlation["possible_relationships"],
            "same_source_group_relationships": correlation["same_source_group_relationships"],
            "source_group_event_ids": correlation["source_group_event_ids"],
            "evidence_relationships": correlation["evidence_relationships"],
            "relationship_semantics": correlation["relationship_semantics"],
            "incident_identity_status": correlation["incident_identity_status"],
            "unrelated_events": correlation["unrelated_events"],
            "affected_assets": correlation["affected_assets"],
            "affected_accounts": correlation["affected_accounts"],
            "affected_services": correlation["affected_services"],
            "attack_sequence": correlation["attack_sequence"],
            "attack_hypotheses": correlation["attack_hypotheses"],
            "evidence_references": correlation["evidence_references"],
            "confidence": correlation["confidence"],
            "uncertainty": correlation["uncertainty"],
            "investigation_gaps": correlation["investigation_gaps"],
            "recommended_next_steps": correlation["recommended_next_steps"],
            "investigation_window": correlation["investigation_window"],
            "facts": correlation["facts"], "inferences": correlation["inferences"],
            "conflicts_and_uncertainty": correlation["conflicts_and_uncertainty"],
            "unsupported_dimensions": correlation["unsupported_dimensions"],
        })
        return incident, evidence, payload

    def _process_job(self, job: dict) -> dict:
        config = config_from_env()
        code = ""
        try:
            batch = self._verified_batch(job, config)
        except ValueError as exc:
            # Fallback is explicit and primary-only; no provider and no related
            # evidence may be introduced after a failed batch check.
            code = str(exc)
            payload = json.loads(job["payload_json"])
            incident, evidence, payload = self._analysis_input(
                payload, job, rows=[payload], config=config)
            envelope = self._fallback_envelope(incident, code)
            self._provider_error = f"{code}: provider authorization denied"
            store = self.delivery
            if store is not None:
                store.audit(str(job["event_id"]), "reconcile_note", code)
        else:
            prompt_payloads = batch.verified_payloads()
            primary = next(item for item in prompt_payloads
                           if item["event_id"] == str(job["event_id"]))
            incident, evidence, payload = self._analysis_input(
                primary, job, rows=prompt_payloads, config=config)
            if batch.verified_payloads() != prompt_payloads:
                raise ValueError("EVIDENCE_MUTATION_AFTER_VERIFICATION")
            # Gate has passed; derived content must still match the frozen batch
            # before any provider is constructed or invoked.
            binding = self._validate_derived(batch, incident, evidence)
            descriptor = batch.authorization
            provider = self._provider(descriptor)
            incident = copy.deepcopy(incident)
            evidence = copy.deepcopy(evidence)
            context = copy.deepcopy(incident.get("analysis_context") or {})
            self._quota_hit = False
            with self._state_lock:
                self._processing = True
            try:
                with self._analysis_store() as store:
                    envelope = ia.analyse(
                        incident, evidence, provider=_ObservedProvider(self, provider),
                        store=store, timeout_s=self.timeout_s,
                        attempt_note="dashboard_v2-ai-l1",
                        rules=context.get("rules"), assets=context.get("assets"),
                        conflicts=context.get("conflicts") or (),
                        required_binding=binding,
                        max_prompt_bytes=ai_provider.MAX_INPUT_BYTES)
            except Exception as exc:
                code = f"WORKER_{type(exc).__name__}"
                envelope = self._fallback_envelope(incident, code)
                self._provider_error = f"{code}: provider unavailable"
            finally:
                with self._state_lock:
                    self._processing = False
            if self._quota_hit:
                # Quota exhausted: keep the alert pending and let the worker
                # idle until Retry-After instead of producing a fallback report.
                self._quota_hit = False
                self.queue.release(
                    job["event_id"],
                    max(1.0, self._pause_until - time.monotonic()))
                store = self.delivery
                if store is not None:
                    store.mark_queued(job["event_id"])
                return {"event_id": job["event_id"], "status": "deferred",
                        "error": QUOTA_ERROR}

        analysis = envelope.get("analysis") or {}
        ai_severity = analysis.get("severity")
        priority = final_priority(job["level"], ai_severity)
        incident_rec = self._upsert_incident(
            incident, job, payload, envelope, priority)
        report_rec = None
        if severity_rank(priority) >= 2:
            report_rec = self._upsert_report(
                incident_rec, incident, job, envelope, priority)
        verdict = verdict_display(envelope)
        fallback = is_fallback(envelope, code)
        status = ("completed_with_fallback" if fallback
                  else "completed_with_review" if is_inconclusive(envelope)
                  else "completed")
        self.queue.complete(job["event_id"], status=status,
                            incident_id=incident_rec["incident_id"],
                            analysis_id=envelope["analysis_id"],
                            report_id=report_rec["report_id"] if report_rec else None,
                            final_priority=priority, verdict=verdict,
                            last_error=self._provider_error if status != "completed" else None)
        store = self.delivery
        if store is not None:
            store.mark_completed(job["event_id"])
        return {"event_id": job["event_id"], "status": status,
                "incident_id": incident_rec["incident_id"],
                "analysis_id": envelope["analysis_id"],
                "report_id": report_rec["report_id"] if report_rec else None,
                "final_priority": priority, "verdict": verdict,
                "fallback": fallback}

    # -- idempotent V2-owned writes ------------------------------------------
    def _upsert_incident(self, incident, job, payload, envelope, priority) -> dict:
        iid = incident["incident_id"]
        ids = [str(eid) for eid in (
            incident.get("contributing_event_ids") or [job["event_id"]])]
        dedup_key = _digest("v2-l1|" + "|".join(sorted(ids)))[:16]
        for rec in reversed(self.service.store.read(si.INCIDENT_FILE)):
            if rec.get("incident_id") == iid or rec.get("dedup_key") == dedup_key:
                return rec
        level = int(job["level"])
        severity = payload.get("severity") if isinstance(payload.get("severity"), dict) else {}
        rec = {
            "incident_id": iid,
            "incident_key": incident.get("incident_key") or iid,
            "dedup_key": dedup_key,
            "source_incident_key": incident.get("incident_key"),
            "source_event_ids": list(ids), "linked_events": list(ids),
            "evidence_refs": list(ids),
            "primary_event_id": incident.get("primary_event_id") or job["event_id"],
            "related_event_ids": list(incident.get("related_event_ids") or []),
            "timeline": list(incident.get("timeline") or []),
            "correlation_summary": incident.get("correlation_summary"),
            "confirmed_relationships": list(incident.get("confirmed_relationships") or []),
            "suspected_relationships": list(incident.get("suspected_relationships") or []),
            "same_source_group_relationships": list(
                incident.get("same_source_group_relationships") or []),
            "source_group_event_ids": list(incident.get("source_group_event_ids") or []),
            "evidence_relationships": list(incident.get("evidence_relationships") or []),
            "relationship_semantics": dict(incident.get("relationship_semantics") or {}),
            "incident_identity_status": incident.get("incident_identity_status"),
            "affected_assets": list(incident.get("affected_assets") or []),
            "attack_sequence": list(incident.get("attack_sequence") or []),
            "attack_hypotheses": list(incident.get("attack_hypotheses") or []),
            "evidence_references": list(incident.get("evidence_references") or []),
            "confidence": incident.get("confidence"),
            "uncertainty": incident.get("uncertainty"),
            "investigation_gaps": list(incident.get("investigation_gaps") or []),
            "recommended_next_steps": list(incident.get("recommended_next_steps") or []),
            "investigation_window": incident.get("investigation_window"),
            "title": _text(incident["title"], 200),
            "description": "Autonomous V2 L1 analysis of an ingested Wazuh alert.",
            "severity": priority, "wazuh_level": level,
            "wazuh_severity_label": _text(severity.get("label"), 32) or wazuh_severity(level),
            "wazuh_severity_display": wazuh_severity(level),
            "analyzer_severity_label": analyzer_severity(level)["label"],
            "severity_mapping_rule": severity_context(level),
            "ai_severity": _text((envelope.get("analysis") or {}).get("severity"), 32),
            "final_priority": priority,
            "status": "pending_l2" if severity_rank(priority) >= 2 else "open",
            "l1_state": "pending_l2" if severity_rank(priority) >= 2 else "analysis_complete",
            "created_by": AI_ACTOR["username"], "role": AI_ACTOR["role"],
            "created_at": _now(), "updated_at": _now(),
            "analysis_id": envelope["analysis_id"],
            "verdict": verdict_display(envelope), "source": "v2-ai-l1",
            "human_approval": False, "l2_accepted": False,
        }
        self.service.store.append(si.INCIDENT_FILE, rec)
        self.service.audit(AI_ACTOR, "ai_l1_incident", iid,
                           {"analysis_id": envelope["analysis_id"],
                            "final_priority": priority, "wazuh_level": level})
        return rec

    def _upsert_report(self, incident_rec, incident, job, envelope, priority) -> dict:
        iid = incident_rec["incident_id"]
        analysis_id = envelope["analysis_id"]
        fields = soc_l1_fields(incident, job["event_id"])
        body = render_report(incident_rec, job, envelope, priority, fields)
        if incident.get("correlation_summary"):
            body += "\n\n## K. Multi-event correlation (observed timeline, evidence, hypotheses)\n"
            body += f"Summary: {_text(incident['correlation_summary'], 500)}\n"
            source_key = incident.get("source_incident_key") or incident.get("incident_key")
            body += (f"Source grouping key: {_text(source_key, 128) or 'unavailable'} "
                     f"(grouping label only, not confirmed incident identity or causality)\n")
            body += ("Source-group event ids: "
                     f"{_text(incident.get('source_group_event_ids'), 300) or 'none'}\n")
            body += ("Strong evidence relationships (not incident confirmation): "
                     f"{_text(incident.get('strong_evidence_relationships') or incident.get('confirmed_relationships'), 800)}\n")
            body += ("Possible relationships (weak or incomplete): "
                     f"{_text(incident.get('possible_relationships'), 800)}\n")
            body += ("Source-group-only relationships: "
                     f"{_text(incident.get('same_source_group_relationships'), 800)}\n")
            body += ("Attack sequence: hypothesis only; timeline order does not prove "
                     "causality. Supporting event ids are carried in each hypothesis.\n")
            body += "Timeline (observed order):\n"
            for row in (incident.get("timeline") or [])[:8]:
                body += (f"- {_text(row.get('ts'), 64)} {_text(row.get('event_id'), 64)} "
                         f"rule {_text(row.get('rule_id'), 64)}: "
                         f"{_text(row.get('description'), 300)}\n")
            body += (f"Investigation limits: "
                     f"{_text(incident.get('investigation_window'), 500)}\n")
        report_id = "rep-l1-" + _digest(f"{iid}|{analysis_id}|{_digest(body)}")[:16]
        for rec in reversed(self.service.store.read(si.REPORT_FILE)):
            if (rec.get("report_id") == report_id
                    or (rec.get("incident_id") == iid
                        and rec.get("source_analysis") == analysis_id)):
                return rec
        rec = {
            "report_id": report_id, "incident_id": iid, "version": 1,
            "supersedes": None, "body": body, "source_fields": fields,
            "evidence_refs": list(incident.get("contributing_event_ids") or [job["event_id"]]),
            "analysis_id": analysis_id,
            "source_analysis": analysis_id, "source": "v2-ai-l1",
            "status": "pending_l2", "created_by": AI_ACTOR["username"],
            "role": AI_ACTOR["role"], "created_at": _now(),
            "final_priority": priority, "verdict": verdict_display(envelope),
            "approval_state": "not_approved", "human_approval": False,
            "l2_accepted": False, "automated_response": False,
        }
        self.service.store.append(si.REPORT_FILE, rec)
        if not any(row.get("incident_id") == iid
                   and row.get("analysis_id") == analysis_id
                   and row.get("status") == "pending_l2"
                   for row in self.service.store.read(si.STATUS_FILE)):
            self.service.store.append(si.STATUS_FILE, {
                "incident_id": iid, "status": "pending_l2",
                "by": AI_ACTOR["username"], "role": AI_ACTOR["role"],
                "analysis_id": analysis_id, "report_id": report_id,
                "final_priority": priority, "ts": _now(),
            })
        self.service.audit(AI_ACTOR, "ai_l1_report_pending_l2", iid,
                           {"report_id": report_id, "analysis_id": analysis_id,
                            "final_priority": priority})
        return rec


def is_fallback(envelope: dict, code: str = "") -> bool:
    gate = envelope.get("gate") if isinstance(envelope.get("gate"), dict) else {}
    return bool(code) or envelope.get("verdict_source") == "fallback" \
        or gate.get("result") == "fallback"


def is_inconclusive(envelope: dict) -> bool:
    gate = envelope.get("gate") if isinstance(envelope.get("gate"), dict) else {}
    return (envelope.get("model_verdict") == "review"
            or envelope.get("decision") == "review"
            or is_fallback(envelope))


def verdict_display(envelope: dict) -> str:
    if is_inconclusive(envelope):
        return "Inconclusive"
    verdict = str((envelope.get("analysis") or {}).get("verdict") or "").lower()
    return {"tp": "True Positive", "fp": "False Positive"}.get(verdict, "Inconclusive")


def _bullets(values, fallback: str) -> str:
    items = []
    for value in values or []:
        text = _text(value, 500)
        if text and text not in items:
            items.append(text)
    return "\n".join(f"- {item}" for item in items) if items else f"- {fallback}"


def render_report(incident_rec: dict, job: dict, envelope: dict, priority: str,
                  fields: dict | None = None) -> str:
    """A–J handoff body. Every section is evidence-linked or marks the gap."""
    fields = fields or {}
    src = f"{fields.get('src_ip') or 'unavailable'}:{fields.get('src_port') or 'unavailable'}"
    dst = f"{fields.get('dst_ip') or 'unavailable'}:{fields.get('dst_port') or 'unavailable'}"
    analysis = envelope.get("analysis") if isinstance(envelope.get("analysis"), dict) else {}
    platform = envelope.get("platform") if isinstance(envelope.get("platform"), dict) else {}
    provenance = envelope.get("provenance") if isinstance(envelope.get("provenance"), dict) else {}
    gate = envelope.get("gate") if isinstance(envelope.get("gate"), dict) else {}
    inconclusive = is_inconclusive(envelope)
    event_id = job["event_id"]
    level = int(job["level"])
    ai_sev = _text(analysis.get("severity"), 32) or "unavailable"
    confidence = analysis.get("confidence")
    confidence = _text(confidence, 32) or "unavailable"
    missing = _bullets(platform.get("missing_evidence") or gate.get("reasons"),
                       "No further stored evidence was supplied for this single Wazuh alert.")
    if inconclusive:
        missing += ("\n- The L1 result is Inconclusive; uncertainty is explicit and "
                    "human L2 adjudication is required.")
    mitre = platform.get("mitre_interpretation") or []
    investigation = _bullets(platform.get("recommended_investigation"),
                             "Correlate the event id with host and identity telemetry.")
    evidence_line = (f"- [{event_id}] rule {_text((analysis.get('evidence') or [{}])[0].get('ref'), 128) or event_id}"
                     f" — original Wazuh alert retained in v2/ingest.jsonl"
                     f" (payload_sha256 {_text(job['payload_sha256'], 64)})")
    return "\n".join([
        f"# A. L1→L2 escalation report — {incident_rec['incident_id']}",
        f"Generated: {incident_rec['created_at']} by {AI_ACTOR['username']} "
        f"(automated L1, not a human analyst)",
        f"Status: pending_l2 | Approval: not approved | L2 accepted: no | "
        f"Automated response: none",
        "",
        "## B. Original alert (preserved)",
        f"Event: {event_id} | Date: {fields.get('date') or 'unavailable'} | "
        f"Source: {src} | Destination: {dst}",
        f"Reason: {fields.get('reason') or 'unavailable'} | "
        f"Severity: {fields.get('severity') or 'unavailable'}",
        f"Wazuh numeric level: {level} | "
        f"Original label: {incident_rec.get('wazuh_severity_label')} | "
        f"V2 display severity: {wazuh_severity(level)}",
        f"Analyzer severity: {_text((platform.get('severity') or {}).get('label'), 32) or 'unavailable'}",
        f"Severity mapping: V2 display {wazuh_severity(level)} | analyzer {analyzer_severity(level)['label']} | final priority = max(V2 display, AI severity).",
        f"Analysis: {_text(incident_rec.get('analysis_id'), 64)} | "
        f"Provider: {_text(provenance.get('provider'), 64) or 'fallback'} | "
        f"Model: {_text(provenance.get('model'), 64) or 'none'}",
        "",
        "## C. Final escalation priority",
        f"Final priority: {priority} (max of original Wazuh severity and AI severity "
        f"{ai_sev}). This is never lower than the original Wazuh severity.",
        "",
        "## D. L1 analysis result",
        f"Verdict: {verdict_display(envelope)} | AI severity: {ai_sev} | "
        f"Confidence: {confidence} | Gate: {_text(gate.get('result'), 64) or 'unavailable'}",
        f"Reason: {_text(analysis.get('reasoning_summary'), 800) or 'No model reasoning available.'}",
        "",
        "## E. Evidence references",
        evidence_line,
        "",
        "## F. Observed facts",
        _bullets(platform.get("observed_facts"), "No structured facts were extracted from the alert."),
        "",
        "## G. Inferences, uncertainty and missing evidence",
        _bullets(platform.get("inferences"), "No inferences were asserted by the L1 analysis."),
        "Missing or uncertain evidence:",
        missing,
        _text(provenance.get("error"), 300)
        and f"Provider note: {_text(provenance.get('error'), 300)}",
        "",
        "## H. MITRE interpretation",
        _bullets(mitre, "No supported MITRE mapping was supplied."),
        "",
        "## I. L2 investigation guidance (advisory only)",
        investigation,
        "Recommended response actions, if any, are advisory and were not executed.",
        "",
        "## J. Escalation handoff",
        "State: pending_l2 — awaiting human SOC L2 review.",
        "No human approval has been granted. SOC L2 has not accepted this incident.",
        "No IP blocking, firewall change, endpoint isolation, process kill, account "
        "disablement, SOAR execution or network modification was performed by this workflow.",
        "This report is generated by an automated L1 analyst and is not an approval record.",
    ])


if __name__ == "__main__":  # pragma: no cover - local smoke entry point
    print("V2 AI L1 worker module; start it from dashboard_v2.app.")
