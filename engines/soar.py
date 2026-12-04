"""AegisSOC custom SOAR core (``aegis.soar.v1``).

Implements PYTHON-ENGINES-SPECIFICATION.md §4: incident/action lifecycle,
approval binding, execution, read-back verification, rollback and append-only
audit. Stdlib only, no daemon, no network, no shell.

Safety defaults, in order of importance:

* ``execute()`` is **dry-run unless told otherwise**. A dry run writes an audit
  line and changes no state; it never claims the approval.
* An approval is bound to ``(incident, action, target, params, evidence)`` by a
  SHA-256 digest, carries an expiry and a single-use nonce, and cannot be
  reused.
* Mutating actions do nothing without an ``executor`` callable. There is
  deliberately no default executor: this module cannot block or isolate
  anything by itself.
* A protected target is refused before any executor is consulted.
* Every transition appends one JSON line containing the seven mandatory
  audit fields.

States are the ones already recorded in the repository (spec §4), not new ones::

    detected -> analyzing -> recommended -> pending_approval -> approved
             -> executing -> pending_verification -> verified
    terminal: verified | failed | expired | rejected

Playbooks, incidents and runs use the same file and the same state names. A
"run" is one playbook applied to one incident; it has no lifecycle of its own,
its state is derived from the actions it requested. Dry-run is the default for
both ``execute()`` and ``trigger_event()``: a dry run records the plan and
changes nothing outside the store.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "aegis.soar.v1"
ROOT = Path(__file__).resolve().parent.parent
ASSET_LIST = ROOT / "conf" / "lists" / "critical-assets"

STATES = (
    "detected", "analyzing", "recommended", "pending_approval", "approved",
    "executing", "pending_verification", "verified", "failed", "expired",
    "rejected",
)
TERMINAL = ("verified", "failed", "expired", "rejected")

# Actions this engine may record. `mutating` actions change something outside
# the store, so they need a real executor and a post-action read-back.
ACTIONS = {
    "notify_analyst": {"mutating": False, "risk": "none", "label": "notify the on-call analyst"},
    "create_task": {"mutating": False, "risk": "none", "label": "open an investigation task"},
    "collect_evidence": {"mutating": False, "risk": "none", "label": "collect evidence references"},
    "enrich_ioc": {"mutating": False, "risk": "none", "label": "enrich an indicator"},
    "block_ip_host": {"mutating": True, "risk": "low", "label": "temporary host-scope IP block"},
    "isolate_host": {"mutating": True, "risk": "medium", "label": "isolate an endpoint agent"},
}

MAX_ACTIONS_PER_HOUR = 10
STALE_EXECUTING_S = 300
DEFAULT_APPROVAL_TTL_S = 600

# Never correctable by config: these are refused even if absent from the list.
BASELINE_PROTECTED = (
    "127.0.0.0/8", "::1/128", "192.0.2.1/32", "192.0.2.100/32", "192.0.2.200/32",
)

AI_ACTORS = ("ai", "aegis-ai", "model", "llm", "assistant")

# --- playbooks ------------------------------------------------------------- #
# Strict: unknown keys are rejected, not ignored. A playbook can only reference
# an action that already exists in ACTIONS, and a target may only use the
# literal tokens below. There is no expression language and no shell.
PLAYBOOK_KEYS = {"playbook_id", "version", "description", "match", "steps", "ttl_s"}
MATCH_KEYS = {"detection_names", "event_types", "source_types", "severity_min",
              "require_mitre", "src_internal", "dst_internal"}
STEP_KEYS = {"action", "target", "params"}
TEMPLATE_TOKENS = {"src_ip", "dst_ip", "incident_id", "event_id", "detection_id"}
MAX_STEPS = 8
DEFAULT_RUN_TTL_S = 3600
MAX_RUN_TTL_S = 7 * 24 * 3600

SEVERITY_ORDER = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# Wazuh rule levels mapped the same way event_schema labels them.
LEVEL_TO_LABEL = ((12, "critical"), (10, "high"), (7, "medium"), (4, "low"))

# netdetect and event_schema use the same variable and the same default.
INTERNAL_NETS = tuple(
    ipaddress.ip_network(item) for item in
    os.environ.get("AEGIS_INTERNAL_NETS", "192.0.2.0/24").split(",") if item.strip()
)

GENESIS_HASH = "0" * 64


def _restrict(path) -> None:
    """POSIX: owner-only. Windows: no-op; ACLs are a deployment concern."""
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

# Cross-platform advisory lock for the audit append. The audit file is shared
# between processes; SQLite's lock does not cover it.
if os.name == "nt":  # pragma: no cover - exercised on the Windows host
    import msvcrt

    def _lock(fh) -> None:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)

    def _unlock(fh) -> None:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
else:  # pragma: no cover - exercised on Linux
    import fcntl

    def _lock(fh) -> None:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)

    def _unlock(fh) -> None:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class SoarError(ValueError):
    """Raised when a request violates the contract. Never a silent no-op."""


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _now(now) -> float:
    return float(now) if now is not None else datetime.now(timezone.utc).timestamp()


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def binding_digest(incident_id: str, action: str, target: str, params: dict, evidence_ids) -> str:
    """Digest over the exact request. Changing any field changes the digest."""
    payload = {
        "incident_id": str(incident_id),
        "action": str(action),
        "target": str(target),
        "params": params or {},
        "evidence_ids": sorted(str(e) for e in evidence_ids or ()),
    }
    return hashlib.sha256(canonical(payload).encode("utf-8")).hexdigest()


def idem_key(incident_id: str, action: str, target: str) -> str:
    return hashlib.sha256(f"{incident_id}|{action}|{target}".encode("utf-8")).hexdigest()


def protected_networks(path: Path | None = None) -> list:
    nets = []
    for item in BASELINE_PROTECTED:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:  # pragma: no cover - constants are valid
            pass
    path = Path(path) if path else ASSET_LIST
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            value = line.split(":", 1)[0].strip()
            if not value:
                continue
            try:
                nets.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                continue
    except OSError:
        pass
    return nets


def is_protected(target: str, path: Path | None = None) -> bool:
    try:
        addr = ipaddress.ip_address(str(target).strip())
    except ValueError:
        return False  # non-IP targets are judged by the caller's own policy
    return any(addr in net for net in protected_networks(path))


def _is_internal(ip) -> bool:
    """Same test as netdetect, so both engines agree on internal/external."""
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:  # TypeError included via str() for None -> "None"
        return False
    return any(addr in net for net in INTERNAL_NETS)


def incident_id_for(event_id: str) -> str:
    """One incident per source event, stable across retries and restarts."""
    return "inc-" + hashlib.sha256(str(event_id).encode("utf-8")).hexdigest()[:16]


# --------------------------------------------------------------------------- #
# playbooks
# --------------------------------------------------------------------------- #

PLAYBOOK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
VERSION_RE = re.compile(r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")
TOKEN_RE = re.compile(r"\{([^{}]*)\}")


def _template_tokens(template) -> list:
    if not isinstance(template, str):
        raise SoarError("target must be a string")
    if template.count("{") != template.count("}"):
        raise SoarError("unbalanced template braces")
    tokens = TOKEN_RE.findall(template)
    unknown = sorted(set(tokens) - TEMPLATE_TOKENS)
    if unknown:
        raise SoarError(f"unknown template tokens: {', '.join(unknown)}")
    if "{" in TOKEN_RE.sub("", template) or "}" in TOKEN_RE.sub("", template):
        raise SoarError("malformed template braces")
    return tokens


def _str_list(value, field: str, *, limit: int = 32) -> list:
    if not isinstance(value, list) or not value or len(value) > limit:
        raise SoarError(f"{field} must be a non-empty list of at most {limit} strings")
    out = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > 128:
            raise SoarError(f"{field} entries must be strings of 1..128 characters")
        out.append(item.strip())
    return out


def validate_playbook(playbook) -> dict:
    """Strict validation. Unknown keys are rejected, never ignored.

    Returns a normalized copy with defaults filled in. No expression language:
    a target is literal text plus the tokens in ``TEMPLATE_TOKENS``.
    """
    if not isinstance(playbook, dict):
        raise SoarError("playbook must be an object")
    unknown = sorted(set(playbook) - PLAYBOOK_KEYS)
    if unknown:
        raise SoarError(f"unknown playbook keys: {', '.join(unknown)}")
    for required in ("playbook_id", "version", "match", "steps"):
        if required not in playbook:
            raise SoarError(f"playbook.{required} is required")

    pid = playbook["playbook_id"]
    if not isinstance(pid, str) or not PLAYBOOK_ID_RE.match(pid):
        raise SoarError("playbook_id must match [a-z0-9][a-z0-9-]{1,63}")
    version = playbook["version"]
    if not isinstance(version, str) or not VERSION_RE.match(version):
        raise SoarError("version must be x.y.z")
    description = playbook.get("description", "")
    if not isinstance(description, str) or len(description) > 500:
        raise SoarError("description must be a string of at most 500 characters")

    ttl_s = playbook.get("ttl_s", DEFAULT_RUN_TTL_S)
    if isinstance(ttl_s, bool) or not isinstance(ttl_s, int) or not 60 <= ttl_s <= MAX_RUN_TTL_S:
        raise SoarError(f"ttl_s must be an integer between 60 and {MAX_RUN_TTL_S}")

    match = playbook["match"]
    if not isinstance(match, dict) or not match:
        raise SoarError("match must be a non-empty object")
    unknown = sorted(set(match) - MATCH_KEYS)
    if unknown:
        raise SoarError(f"unknown match keys: {', '.join(unknown)}")
    norm_match = {}
    for key in ("detection_names", "event_types", "source_types"):
        if key in match:
            norm_match[key] = _str_list(match[key], f"match.{key}")
    if "severity_min" in match:
        if match["severity_min"] not in SEVERITY_ORDER:
            raise SoarError(f"match.severity_min must be one of {sorted(SEVERITY_ORDER)}")
        norm_match["severity_min"] = match["severity_min"]
    for key in ("require_mitre", "src_internal", "dst_internal"):
        if key in match:
            if not isinstance(match[key], bool):
                raise SoarError(f"match.{key} must be a boolean")
            norm_match[key] = match[key]

    steps = playbook["steps"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise SoarError(f"steps must be a list of 1..{MAX_STEPS} steps")
    norm_steps = []
    for index, step in enumerate(steps):
        where = f"steps[{index}]"
        if not isinstance(step, dict):
            raise SoarError(f"{where} must be an object")
        unknown = sorted(set(step) - STEP_KEYS)
        if unknown:
            raise SoarError(f"unknown {where} keys: {', '.join(unknown)}")
        action = step.get("action")
        if action not in ACTIONS:
            raise SoarError(f"{where}.action is not a known action: {action}")
        target = step.get("target", "")
        if not isinstance(target, str) or len(target) > 256:
            raise SoarError(f"{where}.target must be a string of at most 256 characters")
        tokens = _template_tokens(target)
        if action == "block_ip_host" and not tokens:
            try:
                ipaddress.ip_address(target.strip())
            except ValueError:
                raise SoarError(f"{where}.target for block_ip_host must be an IP or a token") from None
        params = step.get("params", {})
        if not isinstance(params, dict):
            raise SoarError(f"{where}.params must be an object")
        if len(canonical(params)) > 4096:
            raise SoarError(f"{where}.params is larger than 4096 bytes")
        norm_steps.append({"action": action, "target": target, "params": dict(params)})

    return {
        "playbook_id": pid, "version": version, "description": description,
        "match": norm_match, "steps": norm_steps, "ttl_s": ttl_s,
    }


def _severity_label(event: dict) -> str:
    severity = event.get("severity")
    if isinstance(severity, dict):
        return str(severity.get("label") or "unknown")
    if isinstance(severity, str) and severity in SEVERITY_ORDER:
        return severity
    return "unknown"


def _detection_names(detection) -> list:
    if not isinstance(detection, dict):
        return []
    names = []
    for key in ("name", "detection_name"):
        if detection.get(key):
            names.append(str(detection[key]))
    return [n.lower() for n in names]


def _detection_mitre(detection, event: dict) -> bool:
    candidates = []
    if isinstance(detection, dict):
        candidates.append(detection.get("mitre"))
    candidates.append(event.get("mitre_technique"))
    for value in candidates:
        if isinstance(value, (list, tuple)) and any(str(v).strip() for v in value):
            return True
    return False


def match_playbook(playbook: dict, event: dict, detection=None) -> dict:
    """Pure trigger condition. Returns ``{"matched": bool, "reason": str}``."""
    match = playbook["match"]
    if "detection_names" in match:
        wanted = {n.lower() for n in match["detection_names"]}
        if not wanted.intersection(_detection_names(detection)):
            return {"matched": False, "reason": "detection_name"}
    if "event_types" in match:
        if str(event.get("event_type") or "").lower() not in \
                {t.lower() for t in match["event_types"]}:
            return {"matched": False, "reason": "event_type"}
    if "source_types" in match:
        if str(event.get("source_type") or "").lower() not in \
                {t.lower() for t in match["source_types"]}:
            return {"matched": False, "reason": "source_type"}
    if "severity_min" in match:
        if SEVERITY_ORDER.get(_severity_label(event), 0) < \
                SEVERITY_ORDER[match["severity_min"]]:
            return {"matched": False, "reason": "severity"}
    if match.get("require_mitre") and not _detection_mitre(detection, event):
        return {"matched": False, "reason": "mitre"}
    if match.get("src_internal") is not None:
        if _is_internal(event.get("src_ip")) is not match["src_internal"]:
            return {"matched": False, "reason": "src_internal"}
    if match.get("dst_internal") is not None:
        if _is_internal(event.get("dst_ip")) is not match["dst_internal"]:
            return {"matched": False, "reason": "dst_internal"}
    return {"matched": True, "reason": "matched"}


def render_target(template: str, values: dict) -> str:
    """Substitute the five allowed tokens. A missing value is an error, never ''."""
    _template_tokens(template)

    def repl(found):
        key = found.group(1)
        if key not in TEMPLATE_TOKENS:
            raise SoarError(f"unknown template token: {key}")
        value = values.get(key)
        if value is None or str(value) == "":
            raise SoarError(f"template value missing: {key}")
        return str(value)

    return TOKEN_RE.sub(repl, template)


# --------------------------------------------------------------------------- #
# store
# --------------------------------------------------------------------------- #

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS actions (
    action_id   TEXT PRIMARY KEY,
    idem_key    TEXT NOT NULL UNIQUE,
    incident_id TEXT NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL,
    params      TEXT NOT NULL,
    evidence    TEXT NOT NULL,
    state       TEXT NOT NULL,
    proposed_by TEXT NOT NULL,
    created_at  REAL NOT NULL,
    started_at  REAL,
    finished_at REAL,
    exec_result TEXT,
    verify_result TEXT,
    rollback_status TEXT,
    error       TEXT
);
CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    action_id   TEXT NOT NULL,
    digest      TEXT NOT NULL,
    approver    TEXT NOT NULL,
    issued_at   REAL NOT NULL,
    expires_at  REAL NOT NULL,
    nonce       TEXT NOT NULL,
    mac         TEXT NOT NULL,
    used_at     REAL
);
CREATE INDEX IF NOT EXISTS actions_state ON actions (state);
CREATE INDEX IF NOT EXISTS approvals_action ON approvals (action_id);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    state       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    title       TEXT NOT NULL,
    event_id    TEXT,
    data        TEXT NOT NULL,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    expires_at  REAL,
    error       TEXT
);
CREATE TABLE IF NOT EXISTS playbooks (
    playbook_id TEXT NOT NULL,
    version     TEXT NOT NULL,
    definition  TEXT NOT NULL,
    created_at  REAL NOT NULL,
    PRIMARY KEY (playbook_id, version)
);
CREATE TABLE IF NOT EXISTS runs (
    run_id      TEXT PRIMARY KEY,
    trigger_key TEXT NOT NULL UNIQUE,
    playbook_id TEXT NOT NULL,
    version     TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    event_id    TEXT NOT NULL,
    dry_run     INTEGER NOT NULL,
    state       TEXT NOT NULL,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    expires_at  REAL NOT NULL,
    error       TEXT
);
CREATE TABLE IF NOT EXISTS run_steps (
    run_id     TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    action     TEXT NOT NULL,
    target     TEXT NOT NULL,
    params     TEXT NOT NULL,
    action_id  TEXT,
    PRIMARY KEY (run_id, step_index)
);
CREATE INDEX IF NOT EXISTS runs_incident ON runs (incident_id);
CREATE INDEX IF NOT EXISTS runs_state ON runs (state);
CREATE INDEX IF NOT EXISTS incidents_state ON incidents (state);
"""


class Store:
    """SQLite-backed single-writer store. Open one per process."""

    def __init__(self, path, *, audit_path=None, hmac_key=None, asset_list=None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.audit_path = Path(audit_path) if audit_path else self.path.with_suffix(".audit.jsonl")
        self.asset_list = Path(asset_list) if asset_list else ASSET_LIST
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(_SCHEMA_SQL)
        self.db.commit()
        _restrict(self.path)
        # A signing key that travels with the store is tamper-evidence, not a
        # secret: production supplies AEGIS_SOAR_KEY from /etc/aegis/secrets.env.
        # shortcut: store-local key only, wire the managed secret before deployment.
        self.key = str(hmac_key or os.environ.get("AEGIS_SOAR_KEY") or self._meta_key()).encode("utf-8")

    # -- plumbing ----------------------------------------------------------- #

    def _meta_key(self) -> str:
        row = self.db.execute("SELECT value FROM meta WHERE key='hmac_key'").fetchone()
        if row:
            return row["value"]
        value = uuid.uuid4().hex + uuid.uuid4().hex
        self.db.execute("INSERT INTO meta (key, value) VALUES ('hmac_key', ?)", (value,))
        self.db.commit()
        return value

    def refresh_key(self) -> None:
        """Re-read the signing key (used after a rotation)."""
        self.key = str(os.environ.get("AEGIS_SOAR_KEY") or self._meta_key()).encode("utf-8")

    def close(self) -> None:
        self.db.close()

    def _row(self, action_id: str) -> sqlite3.Row:
        row = self.db.execute("SELECT * FROM actions WHERE action_id=?", (action_id,)).fetchone()
        if row is None:
            raise SoarError(f"unknown action_id: {action_id}")
        return row

    def _approval(self, action_id: str) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM approvals WHERE action_id=? ORDER BY issued_at DESC LIMIT 1", (action_id,)
        ).fetchone()

    def _audit(self, *, event: str, row: dict, approval_id=None, execution=None,
               verification=None, rollback="not_required", actor="engine", params_digest=None) -> dict:
        line = {
            # seven mandatory fields, in the order the plan states them
            "incident_ref": row.get("incident_id"),
            "evidence_ids": json.loads(row.get("evidence") or "[]"),
            "proposed_action": {"action": row.get("action"), "target": row.get("target"),
                                "params": json.loads(row.get("params") or "{}")},
            "approval": approval_id,
            "execution_result": execution,
            "verification_result": verification,
            "rollback_status": rollback,
            # provenance
            "schema": SCHEMA,
            "event": event,
            "action_id": row.get("action_id"),
            "state": row.get("state"),
            "actor": actor,
            "params_digest": params_digest,
            "timestamp": iso(_now(None)),
        }
        return self._append_audit(line)

    def _append_audit(self, line: dict) -> dict:
        """Append one hash-chained line under a cross-process lock.

        ``line_hash = sha256(prev_hash + canonical(line without line_hash))``.
        Reading the tail on every append is O(file); the file is small by design
        and pruning is a deployment decision, not an engine one.
        shortcut: no head anchor, deleting the trailing lines is not detectable;
        ship the newest line_hash to the SIEM before deployment.
        """
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.audit_path.with_name(self.audit_path.name + ".lock")
        with lock_path.open("a+b") as lock:
            _lock(lock)
            try:
                prev = self._last_audit_hash()
                line = dict(line)
                line["prev_hash"] = prev
                line["line_hash"] = hashlib.sha256(
                    (prev + canonical(line)).encode("utf-8")).hexdigest()
                with self.audit_path.open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(json.dumps(line, sort_keys=True, default=str) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                _restrict(lock_path)
                _restrict(self.audit_path)
            finally:
                _unlock(lock)
        return line

    def _last_audit_hash(self) -> str:
        """Last valid ``line_hash``. A torn tail line does not reset the chain."""
        if not self.audit_path.exists():
            return GENESIS_HASH
        last = GENESIS_HASH
        with self.audit_path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                if not raw.strip():
                    continue
                try:
                    value = json.loads(raw).get("line_hash")
                except ValueError:
                    continue
                if isinstance(value, str) and len(value) == 64:
                    last = value
        return last

    def audit_lines(self) -> list:
        if not self.audit_path.exists():
            return []
        out = []
        for line in self.audit_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out

    def verify_audit(self) -> dict:
        """Recompute the chain. Reports the first broken index, never repairs it."""
        if not self.audit_path.exists():
            return {"ok": True, "lines": 0, "head": GENESIS_HASH}
        prev = GENESIS_HASH
        count = 0
        for index, raw in enumerate(
                self.audit_path.read_text(encoding="utf-8").splitlines()):
            if not raw.strip():
                continue
            try:
                line = json.loads(raw)
            except ValueError:
                return {"ok": False, "lines": count, "broken_at": index,
                        "reason": "malformed line"}
            claimed = line.pop("line_hash", None)
            if line.get("prev_hash") != prev:
                return {"ok": False, "lines": count, "broken_at": index,
                        "reason": "prev_hash mismatch"}
            expected = hashlib.sha256(
                (prev + canonical(line)).encode("utf-8")).hexdigest()
            if not isinstance(claimed, str) or not hmac.compare_digest(expected, claimed):
                return {"ok": False, "lines": count, "broken_at": index,
                        "reason": "line_hash mismatch"}
            prev = claimed
            count += 1
        return {"ok": True, "lines": count, "head": prev}

    def get(self, action_id: str) -> dict:
        return dict(self._row(action_id))

    # -- lifecycle ---------------------------------------------------------- #

    def request_action(self, *, incident_id, action, target, params=None,
                       evidence_ids=(), proposed_by="analyst", now=None) -> dict:
        if action not in ACTIONS:
            raise SoarError(f"unknown action: {action}")
        if not incident_id:
            raise SoarError("incident_id is required")
        if action == "block_ip_host":
            try:
                ipaddress.ip_address(str(target).strip())
            except ValueError:
                raise SoarError("block_ip_host target must be a literal IP address") from None
        evidence_ids = [str(e) for e in evidence_ids or ()]
        if not evidence_ids:
            raise SoarError("at least one evidence id is required")
        incident = self.db.execute(
            "SELECT state FROM incidents WHERE incident_id=?", (str(incident_id),)).fetchone()
        if incident is not None and incident["state"] in TERMINAL:
            raise SoarError(
                f"incident {incident_id} is {incident['state']}; refusing to add actions")
        key = idem_key(incident_id, action, target)
        existing = self.db.execute("SELECT * FROM actions WHERE idem_key=?", (key,)).fetchone()
        if existing:
            return dict(existing) | {"duplicate": True}
        t = _now(now)
        aid = f"act-{uuid.uuid4().hex[:16]}"
        self.db.execute(
            "INSERT INTO actions (action_id, idem_key, incident_id, action, target, params,"
            " evidence, state, proposed_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (aid, key, str(incident_id), action, str(target), canonical(params or {}),
             json.dumps(evidence_ids), "pending_approval", str(proposed_by), t),
        )
        self.db.commit()
        row = dict(self._row(aid))
        self._audit(event="requested", row=row, actor=str(proposed_by),
                    params_digest=binding_digest(incident_id, action, target, params or {}, evidence_ids))
        return row | {"duplicate": False}

    def approve(self, action_id, *, approver, ttl_s: int = DEFAULT_APPROVAL_TTL_S, now=None) -> dict:
        if str(approver).strip().lower() in AI_ACTORS:
            raise SoarError("AI output may propose but may not approve an action")
        row = self._row(action_id)
        if row["state"] != "pending_approval":
            raise SoarError(f"cannot approve action in state {row['state']}")
        if ttl_s <= 0 or ttl_s > 24 * 3600:
            raise SoarError("approval ttl must be between 1 s and 24 h")
        t = _now(now)
        digest = binding_digest(row["incident_id"], row["action"], row["target"],
                                json.loads(row["params"]), json.loads(row["evidence"]))
        approval_id = f"apr-{uuid.uuid4().hex[:16]}"
        nonce = uuid.uuid4().hex
        expires = t + ttl_s
        mac = hmac.new(self.key, canonical({
            "approval_id": approval_id, "action_id": action_id, "digest": digest,
            "approver": approver, "expires_at": expires, "nonce": nonce,
        }).encode("utf-8"), hashlib.sha256).hexdigest()
        self.db.execute(
            "INSERT INTO approvals (approval_id, action_id, digest, approver, issued_at,"
            " expires_at, nonce, mac) VALUES (?,?,?,?,?,?,?,?)",
            (approval_id, action_id, digest, str(approver), t, expires, nonce, mac),
        )
        self.db.execute("UPDATE actions SET state='approved' WHERE action_id=?", (action_id,))
        self.db.commit()
        row = dict(self._row(action_id))
        self._audit(event="approved", row=row, approval_id=approval_id, actor=str(approver),
                    params_digest=digest)
        self._sync_runs_for_action(action_id, now=t)
        return {"approval_id": approval_id, "expires_at": iso(expires), "digest": digest}

    def _check(self, row: dict, appr: sqlite3.Row | None, t: float) -> str:
        if appr is None:
            raise SoarError("no approval on record")
        if appr["used_at"] is not None:
            raise SoarError("approval already used")
        if t > appr["expires_at"]:
            raise SoarError("approval expired")
        recomputed = binding_digest(row["incident_id"], row["action"], row["target"],
                                    json.loads(row["params"]), json.loads(row["evidence"]))
        if not hmac.compare_digest(recomputed, appr["digest"]):
            raise SoarError("request no longer matches the approved parameters")
        mac = hmac.new(self.key, canonical({
            "approval_id": appr["approval_id"], "action_id": appr["action_id"],
            "digest": appr["digest"], "approver": appr["approver"],
            "expires_at": appr["expires_at"], "nonce": appr["nonce"],
        }).encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, appr["mac"]):
            raise SoarError("approval signature invalid")
        if ACTIONS[row["action"]]["mutating"] and is_protected(row["target"], self.asset_list):
            raise SoarError(f"target {row['target']} is protected; refusing before execution")
        recent = self.db.execute(
            "SELECT COUNT(*) AS n FROM actions WHERE created_at > ? AND state IN"
            " ('executing','pending_verification','verified')", (t - 3600,)
        ).fetchone()["n"]
        if recent >= MAX_ACTIONS_PER_HOUR:
            raise SoarError(f"rate limit: {MAX_ACTIONS_PER_HOUR} actions per hour")
        return recomputed

    def execute(self, action_id, *, dry_run=True, executor=None, verifier=None,
                rollback=None, actor="engine", now=None) -> dict:
        row = dict(self._row(action_id))
        appr = self._approval(action_id)
        t = _now(now)
        digest = self._check(row, appr, t)
        if row["state"] in TERMINAL:
            raise SoarError(f"action is already {row['state']}; refusing to execute")
        expired_run = self.db.execute(
            "SELECT r.run_id FROM run_steps s JOIN runs r ON r.run_id = s.run_id"
            " WHERE s.action_id=? AND r.state='expired' LIMIT 1", (action_id,)).fetchone()
        if expired_run is not None:
            raise SoarError(
                f"run {expired_run['run_id']} is expired; refusing to execute")

        if dry_run:
            self._audit(event="dry_run", row=row, approval_id=appr["approval_id"],
                        execution="not executed (dry-run)",
                        verification="skipped", rollback="not_required",
                        actor=actor, params_digest=digest)
            return {"status": "dry_run", "action_id": action_id, "state": row["state"],
                    "verification_result": "skipped"}

        mutating = ACTIONS[row["action"]]["mutating"]
        if mutating and executor is None:
            self.db.execute("UPDATE actions SET state='failed', exec_result=?, finished_at=? WHERE action_id=?",
                            ("blocked: no executor configured", t, action_id))
            self.db.commit()
            row = dict(self._row(action_id))
            self._audit(event="failed", row=row, approval_id=appr["approval_id"],
                        execution="blocked: no executor configured",
                        verification="not attempted", rollback="not_required",
                        actor=actor, params_digest=digest)
            self._sync_runs_for_action(action_id, now=t)
            return {"status": "failed", "action_id": action_id, "state": "failed",
                    "error": "no executor configured"}

        claimed = self.db.execute(
            "UPDATE actions SET state='executing', started_at=? WHERE action_id=? AND state='approved'",
            (t, action_id),
        ).rowcount
        if claimed != 1:
            raise SoarError("action is already claimed")
        self.db.execute("UPDATE approvals SET used_at=? WHERE approval_id=?", (t, appr["approval_id"]))
        self.db.commit()

        try:
            result = executor(row) if executor else {"ok": True, "detail": "recorded only"}
            ok = bool(result.get("ok", False)) if isinstance(result, dict) else bool(result)
            detail = result.get("detail", "") if isinstance(result, dict) else str(result)
        except Exception as exc:  # executor failure must not lose the audit trail
            ok, detail = False, f"executor raised {type(exc).__name__}"

        self.db.execute(
            "UPDATE actions SET state='pending_verification', exec_result=? WHERE action_id=?",
            (f"{'ok' if ok else 'error'}: {detail}", action_id),
        )
        self.db.commit()

        verified, vdetail = False, "verification not attempted after a failed execution"
        if ok:
            if verifier is not None:
                try:
                    verified, vdetail = verifier(dict(self._row(action_id)))
                except Exception as exc:
                    verified, vdetail = False, f"verifier raised {type(exc).__name__}"
            else:
                verified, vdetail = True, "no external state to read back (record-only action)"
        final = "verified" if verified else "failed"
        rollback_status = "not_required"
        if not verified and ok:
            if rollback is not None:
                try:
                    rollback_status = "rolled_back" if rollback(dict(self._row(action_id))) else "rollback_failed"
                except Exception:
                    rollback_status = "rollback_failed"
            else:
                rollback_status = "not_available"
        self.db.execute(
            "UPDATE actions SET state=?, verify_result=?, rollback_status=?, finished_at=? WHERE action_id=?",
            (final, vdetail, rollback_status, _now(now), action_id),
        )
        self.db.commit()
        row = dict(self._row(action_id))
        self._audit(event=final, row=row, approval_id=appr["approval_id"],
                    execution=f"{'ok' if ok else 'error'}: {detail}",
                    verification=vdetail, rollback=rollback_status,
                    actor=actor, params_digest=digest)
        self._sync_runs_for_action(action_id, now=now)
        return {"status": final, "action_id": action_id, "state": final,
                "verification_result": vdetail, "rollback_status": rollback_status}

    def reconcile(self, *, stale_s: int = STALE_EXECUTING_S, verifier=None,
                  rollback=None, actor="engine", now=None) -> list:
        """Reconcile jobs interrupted mid-execution. Read-back decides, not a guess.

        Verification runs before anything else: if the effect is present the row
        becomes ``verified``, otherwise ``failed``. A rollback callable is only
        consulted when verification did not confirm the effect, and its outcome
        is recorded — never assumed.
        """
        t = _now(now)
        stale = self.db.execute(
            "SELECT * FROM actions WHERE state='executing' AND started_at < ?", (t - stale_s,)
        ).fetchall()
        out = []
        for raw in stale:
            row = dict(raw)
            if verifier is None:
                out.append({"action_id": row["action_id"], "status": "needs_verifier"})
                continue
            try:
                ok, detail = verifier(row)
            except Exception as exc:
                ok, detail = False, f"verifier raised {type(exc).__name__}"
            state = "verified" if ok else "failed"
            rollback_status = "not_required"
            if not ok and rollback is not None:
                try:
                    rollback_status = "rolled_back" if rollback(row) else "rollback_failed"
                except Exception:
                    rollback_status = "rollback_failed"
            self.db.execute(
                "UPDATE actions SET state=?, verify_result=?, rollback_status=?, finished_at=? WHERE action_id=?",
                (state, f"reconciled after interruption: {detail}", rollback_status, t, row["action_id"]),
            )
            self.db.commit()
            self._audit(event="reconciled", row=dict(self._row(row["action_id"])),
                        execution=row.get("exec_result"), verification=detail,
                        rollback=rollback_status, actor=actor)
            self._sync_runs_for_action(row["action_id"], now=t)
            out.append({"action_id": row["action_id"], "status": state, "detail": detail})
        return out

    # -- incidents / playbooks / runs ---------------------------------------- #

    def _incident_row(self, incident_id):
        return self.db.execute("SELECT * FROM incidents WHERE incident_id=?",
                               (str(incident_id),)).fetchone()

    def incident(self, incident_id) -> dict:
        row = self._incident_row(incident_id)
        if row is None:
            raise SoarError(f"unknown incident_id: {incident_id}")
        out = dict(row)
        out["data"] = json.loads(out["data"])
        return out

    def run(self, run_id) -> dict:
        row = self.db.execute("SELECT * FROM runs WHERE run_id=?", (str(run_id),)).fetchone()
        if row is None:
            raise SoarError(f"unknown run_id: {run_id}")
        return dict(row)

    def _audit_record(self, event, *, incident_id, evidence_ids, action, target,
                      params, ref, state, **kw):
        """Audit a non-action row (incident, playbook, run) with the same fields."""
        row = {
            "incident_id": incident_id,
            "evidence": json.dumps([str(e) for e in evidence_ids or ()]),
            "action": action,
            "target": target,
            "params": canonical(params or {}),
            "action_id": ref,
            "state": state,
        }
        return self._audit(event=event, row=row, **kw)

    def _set_incident_state(self, incident_id, state, *, now=None, error=None,
                            actor="engine", event="incident_state") -> dict:
        if state not in STATES:
            raise SoarError(f"unknown state: {state}")
        current = self._incident_row(incident_id)
        if current is None:
            raise SoarError(f"unknown incident_id: {incident_id}")
        if current["state"] in TERMINAL and current["state"] != state:
            raise SoarError(
                f"incident {incident_id} is {current['state']}; refusing to reopen it")
        t = _now(now)
        self.db.execute(
            "UPDATE incidents SET state=?, updated_at=?, error=? WHERE incident_id=?",
            (state, t, error, incident_id))
        self.db.commit()
        self._audit_record(event, incident_id=incident_id, evidence_ids=[],
                           action="incident.state", target=state,
                           params={"error": error}, ref=incident_id, state=state,
                           actor=actor, execution=error)
        return dict(self._incident_row(incident_id))

    def _ensure_incident(self, *, event, detection, now=None) -> dict:
        event_id = str(event.get("event_id") or "").strip()
        if not event_id:
            raise SoarError("event.event_id is required")
        incident_id = incident_id_for(event_id)
        existing = self._incident_row(incident_id)
        if existing is not None:
            return dict(existing)
        t = _now(now)
        severity = _severity_label(event)
        if isinstance(detection, dict) and detection.get("severity") in SEVERITY_ORDER:
            severity = detection["severity"]
        title = str((detection or {}).get("name") or "") if isinstance(detection, dict) else ""
        if not title:
            title = (f"{event.get('event_type') or 'event'} from "
                     f"{event.get('src_ip') or 'unknown'}")
        self.db.execute(
            "INSERT INTO incidents (incident_id, state, severity, title, event_id, data,"
            " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
            (incident_id, "detected", severity, title[:300], event_id,
             canonical({"event": event, "detection": detection}), t, t))
        self.db.commit()
        self._audit_record("incident_detected", incident_id=incident_id,
                           evidence_ids=[event_id], action="incident.open",
                           target=incident_id, params={"event_id": event_id},
                           ref=incident_id, state="detected")
        return dict(self._incident_row(incident_id))

    def register_playbook(self, playbook, *, now=None) -> dict:
        """Validate and store one immutable (playbook_id, version)."""
        normalized = validate_playbook(playbook)
        key = (normalized["playbook_id"], normalized["version"])
        existing = self.db.execute(
            "SELECT definition FROM playbooks WHERE playbook_id=? AND version=?",
            key).fetchone()
        if existing is not None:
            if canonical(json.loads(existing["definition"])) == canonical(normalized):
                return normalized | {"duplicate": True}
            raise SoarError(
                f"playbook {key[0]} {key[1]} is already registered with a different definition")
        self.db.execute(
            "INSERT INTO playbooks (playbook_id, version, definition, created_at)"
            " VALUES (?,?,?,?)", (key[0], key[1], canonical(normalized), _now(now)))
        self.db.commit()
        self._audit_record("playbook_registered", incident_id=None, evidence_ids=[],
                           action="playbook.register", target=key[0],
                           params={"version": key[1]}, ref=f"{key[0]}@{key[1]}",
                           state="registered")
        return normalized | {"duplicate": False}

    def playbooks(self) -> list:
        rows = self.db.execute(
            "SELECT definition FROM playbooks ORDER BY playbook_id, version").fetchall()
        return [json.loads(row["definition"]) for row in rows]

    def _derive_run_state(self, run_id) -> str:
        """Derive a run state from the actions it requested. No parallel lifecycle."""
        run = self.run(run_id)
        if run["state"] in TERMINAL:
            return run["state"]
        if run["dry_run"]:
            return "recommended"
        steps = self.db.execute(
            "SELECT action_id FROM run_steps WHERE run_id=? ORDER BY step_index",
            (run_id,)).fetchall()
        states = [self._row(step["action_id"])["state"] for step in steps
                  if step["action_id"]]
        if not states:
            return "recommended"
        for state in ("executing", "pending_verification", "pending_approval", "approved"):
            if state in states:
                return state
        if all(state == "verified" for state in states):
            return "verified"
        if all(state in TERMINAL for state in states):
            return "failed"
        return "recommended"

    def sync_run(self, run_id, *, now=None, actor="engine") -> dict:
        """Refresh the derived run state and expire it when its TTL has elapsed."""
        run = self.run(run_id)
        if run["state"] in TERMINAL:
            return run
        t = _now(now)
        error = None
        if t > run["expires_at"]:
            state, error = "expired", "run ttl elapsed"
        else:
            state = self._derive_run_state(run_id)
        if state != run["state"]:
            self.db.execute(
                "UPDATE runs SET state=?, updated_at=?, error=? WHERE run_id=?",
                (state, t, error, run_id))
            self.db.commit()
            self._audit_record(
                "run_state", incident_id=run["incident_id"],
                evidence_ids=[run["event_id"]],
                action=f"playbook:{run['playbook_id']}", target=run_id,
                params={"version": run["version"]}, ref=run_id, state=state,
                actor=actor, execution=error)
            if state in TERMINAL:
                incident = self._incident_row(run["incident_id"])
                if incident is not None and incident["state"] not in TERMINAL:
                    self._set_incident_state(run["incident_id"], state, now=t,
                                             error=error, actor=actor)
        return self.run(run_id)

    def _sync_runs_for_action(self, action_id, *, now=None) -> list:
        rows = self.db.execute(
            "SELECT DISTINCT run_id FROM run_steps WHERE action_id=?",
            (action_id,)).fetchall()
        return [self.sync_run(row["run_id"], now=now) for row in rows]

    def _start_run(self, *, playbook, event, detection, incident_id,
                   dry_run, now, actor) -> dict:
        """One run per (event, playbook version, mode). Dry run records the plan only."""
        event_id = str(event["event_id"])
        trigger = hashlib.sha256(canonical({
            "event_id": event_id,
            "playbook_id": playbook["playbook_id"],
            "version": playbook["version"],
            "dry_run": bool(dry_run),
        }).encode("utf-8")).hexdigest()
        existing = self.db.execute(
            "SELECT * FROM runs WHERE trigger_key=?", (trigger,)).fetchone()
        if existing is not None:
            return dict(existing) | {"duplicate": True}
        t = _now(now)
        run_id = "run-" + trigger[:16]
        detection_id = (detection or {}).get("detection_id") if isinstance(detection, dict) else None
        values = {
            "src_ip": event.get("src_ip"), "dst_ip": event.get("dst_ip"),
            "incident_id": incident_id, "event_id": event_id,
            "detection_id": detection_id,
        }
        evidence = []
        if isinstance(detection, dict):
            evidence = [str(ref) for ref in detection.get("evidence") or ()]
        evidence = (evidence or [event_id])[:20]
        expires = t + int(playbook.get("ttl_s") or DEFAULT_RUN_TTL_S)
        # Render and check the whole plan before writing anything: a bad token
        # must not leave a half-created run behind.
        plan = []
        for index, step in enumerate(playbook["steps"]):
            target = render_target(step.get("target", ""), values)
            if step["action"] == "block_ip_host":
                try:
                    ipaddress.ip_address(target.strip())
                except ValueError:
                    raise SoarError(
                        f"steps[{index}].target for block_ip_host is not an IP: {target}") from None
            plan.append((step, target))
        self.db.execute(
            "INSERT INTO runs (run_id, trigger_key, playbook_id, version, incident_id,"
            " event_id, dry_run, state, created_at, updated_at, expires_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (run_id, trigger, playbook["playbook_id"], playbook["version"], incident_id,
             event_id, 1 if dry_run else 0, "recommended", t, t, expires))
        for index, (step, target) in enumerate(plan):
            action_id = None
            if not dry_run:
                row = self.request_action(
                    incident_id=incident_id, action=step["action"], target=target,
                    params=step.get("params") or {}, evidence_ids=evidence,
                    proposed_by=actor, now=t)
                action_id = row["action_id"]
            self.db.execute(
                "INSERT INTO run_steps (run_id, step_index, action, target, params,"
                " action_id) VALUES (?,?,?,?,?,?)",
                (run_id, index, step["action"], target,
                 canonical(step.get("params") or {}), action_id))
        self.db.commit()
        state = "recommended"
        if not dry_run:
            self._set_incident_state(incident_id, "recommended", now=t, actor=actor)
            state = self._derive_run_state(run_id)
            self.db.execute("UPDATE runs SET state=?, updated_at=? WHERE run_id=?",
                            (state, t, run_id))
            self.db.commit()
            if state != "recommended":
                self._set_incident_state(incident_id, "pending_approval", now=t, actor=actor)
        self._audit_record(
            "planned" if dry_run else "triggered", incident_id=incident_id,
            evidence_ids=evidence, action=f"playbook:{playbook['playbook_id']}",
            target=event.get("dst_ip") or event.get("src_ip") or event_id,
            params={"version": playbook["version"], "steps": len(playbook["steps"])},
            ref=run_id, state=state, actor=actor)
        return self.run(run_id)

    def trigger_event(self, event, *, detection=None, now=None, dry_run=True,
                      playbook_id=None, actor="playbook") -> dict:
        """Match one normalized event against registered playbooks.

        Dry run is the default: the plan is written to ``run_steps`` and no
        ``actions`` row exists afterwards. The incident stays at ``analyzing``.
        """
        if not isinstance(event, dict):
            raise SoarError("event must be an object")
        for field in ("event_id", "event_type", "source_type"):
            if not str(event.get(field) or "").strip():
                raise SoarError(f"event.{field} is required")
        if detection is not None:
            if not isinstance(detection, dict):
                raise SoarError("detection must be an object")
            if detection.get("severity") is not None and \
                    detection["severity"] not in SEVERITY_ORDER:
                raise SoarError(f"detection.severity must be one of {sorted(SEVERITY_ORDER)}")

        incident = self._ensure_incident(event=event, detection=detection, now=now)
        incident_id = incident["incident_id"]
        if incident["state"] in TERMINAL:
            raise SoarError(
                f"incident {incident_id} is {incident['state']}; refusing to trigger")

        candidates = [pb for pb in self.playbooks()
                      if not playbook_id or pb["playbook_id"] == playbook_id]
        chosen, reason = None, "no_match"
        for playbook in candidates:
            verdict = match_playbook(playbook, event, detection)
            if verdict["matched"]:
                chosen = playbook
                break
            reason = verdict["reason"]
        if chosen is None:
            self._audit_record(
                "trigger_no_match", incident_id=incident_id,
                evidence_ids=[event["event_id"]], action="playbook.trigger",
                target="", params={"playbook_id": playbook_id, "reason": reason},
                ref=incident_id, state=incident["state"], actor=actor)
            return {"status": "no_match", "incident_id": incident_id,
                    "run_id": None, "reason": reason, "state": incident["state"]}

        if incident["state"] == "detected":
            self._set_incident_state(incident_id, "analyzing", now=now, actor=actor)
        run = self._start_run(playbook=chosen, event=event, detection=detection,
                              incident_id=incident_id, dry_run=dry_run,
                              now=now, actor=actor)
        duplicate = bool(run.pop("duplicate", False))
        return {
            "status": "duplicate" if duplicate else ("dry_run" if dry_run else "triggered"),
            "incident_id": incident_id, "run_id": run["run_id"],
            "playbook_id": run["playbook_id"], "version": run["version"],
            "state": run["state"], "dry_run": bool(run["dry_run"]),
            "duplicate": duplicate,
        }

    def sweep_expired(self, *, now=None, actor="engine") -> dict:
        """Deterministic TTL sweep. Only rows already carrying an expiry are touched."""
        t = _now(now)
        out = {"actions": [], "runs": [], "incidents": []}
        expired = self.db.execute(
            "SELECT a.* FROM actions a JOIN approvals p ON p.approval_id = ("
            "  SELECT approval_id FROM approvals WHERE action_id = a.action_id"
            "  ORDER BY issued_at DESC LIMIT 1)"
            " WHERE a.state='approved' AND p.used_at IS NULL AND p.expires_at < ?"
            " ORDER BY a.action_id", (t,)).fetchall()
        for row in expired:
            self.db.execute(
                "UPDATE actions SET state='expired', error=?, finished_at=?"
                " WHERE action_id=?", ("approval expired", t, row["action_id"]))
            self.db.commit()
            out["actions"].append(row["action_id"])
            self._audit(event="expired", row=dict(self._row(row["action_id"])),
                        execution="not executed", verification="not attempted",
                        rollback="not_required", actor=actor)

        runs = self.db.execute(
            "SELECT * FROM runs WHERE expires_at < ? AND state NOT IN"
            " ('verified','failed','expired','rejected') ORDER BY run_id", (t,)).fetchall()
        for row in runs:
            self.db.execute(
                "UPDATE runs SET state='expired', error=?, updated_at=? WHERE run_id=?",
                ("run ttl elapsed", t, row["run_id"]))
            self.db.commit()
            out["runs"].append(row["run_id"])
            self._audit_record(
                "run_state", incident_id=row["incident_id"],
                evidence_ids=[row["event_id"]],
                action=f"playbook:{row['playbook_id']}", target=row["run_id"],
                params={"version": row["version"]}, ref=row["run_id"],
                state="expired", actor=actor, execution="run ttl elapsed")
            incident = self._incident_row(row["incident_id"])
            if incident is not None and incident["state"] not in TERMINAL:
                self._set_incident_state(row["incident_id"], "expired", now=t,
                                         error="run ttl elapsed", actor=actor)
                out["incidents"].append(row["incident_id"])

        incidents = self.db.execute(
            "SELECT * FROM incidents WHERE expires_at IS NOT NULL AND expires_at < ?"
            " AND state NOT IN ('verified','failed','expired','rejected')"
            " ORDER BY incident_id", (t,)).fetchall()
        for row in incidents:
            self._set_incident_state(row["incident_id"], "expired", now=t,
                                     error="incident ttl elapsed", actor=actor)
            out["incidents"].append(row["incident_id"])
        return out

    def history(self, *, incident_id=None, run_id=None, action_id=None,
                limit: int = 200) -> dict:
        """Read-only view: incident, runs, actions and the audit lines for them."""
        out = {"incident": None, "runs": [], "actions": [], "audit": []}
        if incident_id:
            out["incident"] = self.incident(incident_id)
        if run_id:
            out["runs"] = [self.run(run_id)]
        elif incident_id:
            out["runs"] = [dict(row) for row in self.db.execute(
                "SELECT * FROM runs WHERE incident_id=? ORDER BY created_at LIMIT ?",
                (incident_id, limit)).fetchall()]
        sql, args = "SELECT * FROM actions WHERE 1=1", []
        if incident_id:
            sql += " AND incident_id=?"
            args.append(incident_id)
        if action_id:
            sql += " AND action_id=?"
            args.append(action_id)
        sql += " ORDER BY created_at LIMIT ?"
        args.append(limit)
        out["actions"] = [dict(row) for row in self.db.execute(sql, args).fetchall()]
        out["audit"] = [
            line for line in self.audit_lines()
            if (not incident_id or line.get("incident_ref") == incident_id)
            and (not run_id or line.get("action_id") == run_id)
            and (not action_id or line.get("action_id") == action_id)
        ][-limit:]
        return out

    def describe(self) -> dict:
        def counts(table: str) -> dict:
            return {row["state"]: row["n"] for row in self.db.execute(
                f"SELECT state, COUNT(*) AS n FROM {table} GROUP BY state").fetchall()}

        return {
            "schema": SCHEMA,
            "states": list(STATES),
            "terminal": list(TERMINAL),
            "actions": dict(ACTIONS),
            "max_actions_per_hour": MAX_ACTIONS_PER_HOUR,
            "default_mode": "dry_run",
            "protected": [str(n) for n in protected_networks(self.asset_list)],
            "playbooks": self.db.execute(
                "SELECT COUNT(*) AS n FROM playbooks").fetchone()["n"],
            "incidents": counts("incidents"),
            "runs": counts("runs"),
            "audit": self.verify_audit(),
            "deployed": False,
        }
