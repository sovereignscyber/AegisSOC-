#!/usr/bin/env python3
"""Strict validator for the ``aegis.ai.v1`` analysis contract.

The AI is a decision-support component: every field it emits must be checkable
against the event it analysed. This module is the gate between "the model said
something" and "the platform may store it".

Rules enforced here:

* every required field present, no unknown top-level keys
* enums closed (verdict, severity, attack category)
* probabilities in 0..1, ISO-8601 UTC timestamps
* every MITRE id carries an ``evidence_ref`` that exists in ``evidence``
  (an unsupported mapping invalidates the analysis)
* every evidence ref and related event id must exist in the supplied input set
  when one is given

Usage::

    from ai_contract import ContractError, validate
    try:
        obj = validate(analysis, known_event_ids=feed_ids)
    except ContractError as exc:
        for error in exc.errors:
            print(error)
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

SCHEMA = "aegis.ai.v1"
PROMPT_VERSION = "aegis.ai.v1/2026-11-17"

VERDICTS = ("tp", "fp", "review")
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
CATEGORIES = (
    "Brute Force", "Credential Abuse", "Malware Activity", "Ransomware Indicators",
    "Web Attacks", "SQL Injection", "Cross-Site Scripting", "Reconnaissance",
    "Port Scanning", "Lateral Movement", "Privilege Escalation", "Persistence",
    "Command and Control", "Data Exfiltration", "Denial of Service",
    "Suspicious DNS Activity", "Unknown", "Needs Investigation",
)
EVIDENCE_KINDS = ("alert", "network", "asset", "threat_intel", "history", "rule")
INDICATOR_TYPES = ("ip", "domain", "hash", "user", "process", "url")

REQUIRED = (
    "schema", "analysis_id", "incident_id", "event_id", "verdict",
    "attack_category", "attack_description", "severity", "confidence",
    "false_positive_probability", "mitre_tactics", "mitre_techniques",
    "evidence", "affected_assets", "source_indicators",
    "destination_indicators", "related_events", "investigation_steps",
    "recommended_response", "analyst_attention_required", "reasoning_summary",
    "model_information", "analysis_timestamp",
)

_TACTIC = re.compile(r"^TA\d{4}$")
_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
_MODEL_FIELDS = ("provider", "model", "prompt_version")


class ContractError(ValueError):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("; ".join(errors))


def _iso_utc(value) -> bool:
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
        return True
    except ValueError:
        return False


def _prob(errors: list[str], obj: dict, key: str) -> None:
    value = obj.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        errors.append(f"{key}: must be a number 0..1")
        return
    if not 0.0 <= float(value) <= 1.0:
        errors.append(f"{key}: {value} outside 0..1")


def _string_list(errors: list[str], obj: dict, key: str, *, allow_empty=True) -> None:
    value = obj.get(key)
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        errors.append(f"{key}: must be a list of non-empty strings")
    elif not allow_empty and not value:
        errors.append(f"{key}: must not be empty")


def validate(analysis, *, known_event_ids=None, known_refs=None) -> dict:
    """Return the validated object or raise ContractError with every problem found."""
    errors: list[str] = []
    if not isinstance(analysis, dict):
        raise ContractError(["analysis: must be a JSON object"])

    for key in REQUIRED:
        if key not in analysis:
            errors.append(f"{key}: missing")
    unknown = sorted(set(analysis) - set(REQUIRED))
    for key in unknown:
        errors.append(f"{key}: unknown field (contract is closed)")

    if analysis.get("schema") != SCHEMA:
        errors.append(f"schema: must be {SCHEMA!r}")

    for key in ("analysis_id", "incident_id", "event_id"):
        value = analysis.get(key)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"{key}: must be a non-empty string")

    if analysis.get("verdict") not in VERDICTS:
        errors.append(f"verdict: must be one of {VERDICTS}")
    if analysis.get("severity") not in SEVERITIES:
        errors.append(f"severity: must be one of {SEVERITIES}")
    if analysis.get("attack_category") not in CATEGORIES:
        errors.append(f"attack_category: must be one of {CATEGORIES}")

    for key in ("attack_description", "reasoning_summary"):
        value = analysis.get(key)
        if not isinstance(value, str) or len(value.strip()) < 10:
            errors.append(f"{key}: must be at least 10 characters")

    _prob(errors, analysis, "confidence")
    _prob(errors, analysis, "false_positive_probability")

    if not isinstance(analysis.get("analyst_attention_required"), bool):
        errors.append("analyst_attention_required: must be a boolean")
    if not _iso_utc(analysis.get("analysis_timestamp")):
        errors.append("analysis_timestamp: must be ISO-8601 UTC ending in Z")

    # evidence first: MITRE, assets and indicators point into it
    evidence = analysis.get("evidence")
    refs: set[str] = set()
    if not isinstance(evidence, list) or not evidence:
        errors.append("evidence: must be a non-empty list")
    else:
        for index, item in enumerate(evidence):
            where = f"evidence[{index}]"
            if not isinstance(item, dict):
                errors.append(f"{where}: must be an object")
                continue
            missing = {"ref", "kind", "summary"} - set(item)
            if missing:
                errors.append(f"{where}: missing {sorted(missing)}")
                continue
            extra = set(item) - {"ref", "kind", "summary"}
            if extra:
                errors.append(f"{where}: unknown fields {sorted(extra)}")
            ref = item.get("ref")
            if not isinstance(ref, str) or not ref.strip():
                errors.append(f"{where}.ref: must be a non-empty string")
            elif ref in refs:
                errors.append(f"{where}.ref: duplicate {ref!r}")
            else:
                refs.add(ref)
            if item.get("kind") not in EVIDENCE_KINDS:
                errors.append(f"{where}.kind: must be one of {EVIDENCE_KINDS}")
            if not isinstance(item.get("summary"), str) or not item.get("summary").strip():
                errors.append(f"{where}.summary: must be a non-empty string")

    if known_refs is not None:
        for ref in sorted(refs - set(known_refs)):
            errors.append(f"evidence.ref: {ref!r} is not present in the analysed input")

    for key, pattern, label in (("mitre_tactics", _TACTIC, "TA####"),
                                ("mitre_techniques", _TECHNIQUE, "T####(.###)")):
        items = analysis.get(key)
        if not isinstance(items, list):
            errors.append(f"{key}: must be a list")
            continue
        for index, item in enumerate(items):
            where = f"{key}[{index}]"
            if not isinstance(item, dict):
                errors.append(f"{where}: must be an object with id/evidence_ref")
                continue
            missing = {"id", "evidence_ref"} - set(item)
            if missing:
                errors.append(f"{where}: missing {sorted(missing)}")
                continue
            extra = set(item) - {"id", "name", "evidence_ref", "observed"}
            if extra:
                errors.append(f"{where}: unknown fields {sorted(extra)}")
            if not isinstance(item.get("id"), str) or not pattern.match(item["id"]):
                errors.append(f"{where}.id: must look like {label}")
            if item.get("evidence_ref") not in refs:
                errors.append(f"{where}.evidence_ref: must reference an item in evidence")
            if "observed" in item and not isinstance(item["observed"], bool):
                errors.append(f"{where}.observed: must be a boolean")

    if not isinstance(analysis.get("affected_assets"), list) or \
            not all(isinstance(a, str) for a in analysis["affected_assets"]):
        errors.append("affected_assets: must be a list of strings")

    for key in ("source_indicators", "destination_indicators"):
        items = analysis.get(key)
        if not isinstance(items, list):
            errors.append(f"{key}: must be a list")
            continue
        for index, item in enumerate(items):
            where = f"{key}[{index}]"
            if not isinstance(item, dict) or set(item) != {"type", "value"}:
                errors.append(f"{where}: must be an object with exactly type/value")
                continue
            if item["type"] not in INDICATOR_TYPES:
                errors.append(f"{where}.type: must be one of {INDICATOR_TYPES}")
            if not isinstance(item["value"], str) or not item["value"].strip():
                errors.append(f"{where}.value: must be a non-empty string")

    related = analysis.get("related_events")
    if not isinstance(related, list) or not all(isinstance(r, str) for r in related):
        errors.append("related_events: must be a list of event ids")
    elif known_event_ids is not None:
        for event_id in related:
            if event_id not in known_event_ids:
                errors.append(f"related_events: {event_id!r} is unknown")

    _string_list(errors, analysis, "investigation_steps", allow_empty=False)
    _string_list(errors, analysis, "recommended_response")

    model = analysis.get("model_information")
    if not isinstance(model, dict):
        errors.append("model_information: must be an object")
    else:
        for key in _MODEL_FIELDS:
            if not isinstance(model.get(key), str) or not model[key].strip():
                errors.append(f"model_information.{key}: must be a non-empty string")
        extra = set(model) - set(_MODEL_FIELDS) - {"temperature", "host"}
        if extra:
            errors.append(f"model_information: unknown fields {sorted(extra)}")
        if "temperature" in model and not isinstance(model["temperature"], (int, float)):
            errors.append("model_information.temperature: must be a number")

    if errors:
        raise ContractError(errors)
    return analysis


def describe() -> dict:
    """Contract summary for prompt builders and docs."""
    return {"schema": SCHEMA, "prompt_version": PROMPT_VERSION,
            "required": list(REQUIRED), "verdicts": list(VERDICTS),
            "severities": list(SEVERITIES), "categories": list(CATEGORIES),
            "evidence_kinds": list(EVIDENCE_KINDS)}
