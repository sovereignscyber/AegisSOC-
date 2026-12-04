"""AegisSOC internal event schema ``aegis.event.v1``.

Implements AEGISSOC-API-CONTRACT.md §4: one normalized record per line, a
mandatory back-reference to the raw log, bounded original_event, quarantine
instead of invention, and dedupe on the documented 60-second key.

Input is whatever ``netdetect.normalize`` already produced (``aegis.net.v1``),
or a Wazuh ``aegis.alert.v3`` record. This module does not re-parse Zeek or
Suricata: the parsing lives in ``netdetect`` and is reused here.

Rules enforced (they are the reason this module exists):

* a record without a timestamp or without a raw-log reference is quarantined,
  never patched with a guessed value;
* a duplicate is dropped and counted, never re-emitted;
* an invalid IP or port is dropped from the record and named in
  ``field_invalid``; the event itself survives;
* ``original_event`` is capped at 4 KiB with ``truncated: true``.

Stdlib only, no network, no daemon.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path

from netdetect import INTERNAL_NETS, iso, parse_ts

SCHEMA = "aegis.event.v1"
ROOT = Path(__file__).resolve().parent.parent
ASSET_LIST = ROOT / "conf" / "lists" / "critical-assets"

SOURCE_TYPES = ("endpoint", "network", "application", "auth", "firewall", "ti", "ai")
EVENT_TYPES = ("auth", "process", "file", "network", "dns", "http", "alert",
               "integrity", "config")
ZONES = ("lan", "dmz", "wan", "local", "unknown")
VERDICTS = ("tp", "fp", "suspicious", "insufficient_evidence")
AUTH_OUTCOMES = ("success", "failure")
ENRICH_STATES = ("none", "cached", "fresh", "partial", "unavailable")

MAX_ORIGINAL_BYTES = 4096
DEDUPE_TTL_S = 24 * 3600
DEDUPE_WINDOW_S = 60

# netdetect `kind` -> aegis.event.v1 `event_type`. Anything not listed is
# mapped by origin, and an unmappable record is quarantined rather than guessed.
KIND_TO_TYPE = {
    "auth": "auth", "login": "auth", "process": "process", "file": "file",
    "dns": "dns", "http": "http", "alert": "alert", "integrity": "integrity",
    "config": "config", "conn": "network", "flow": "network",
}
ORIGIN_TO_TYPE = {"zeek": "network", "suricata": "network", "alert": "alert"}


class Quarantine(Exception):
    """A record that cannot become an event. Carries a stable reason string."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _utc(value) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc)
    return datetime.fromtimestamp(float(value), timezone.utc)


def _label(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 10:
        return "high"
    if level >= 7:
        return "medium"
    if level >= 4:
        return "low"
    return "unknown"


def _int(value, lo: int, hi: int) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if lo <= number <= hi else None


def _ip(value) -> str | None:
    if not value:
        return None
    try:
        ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None
    return str(value).strip()


def _text(value, limit: int) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text[:limit] if text else None


def _float(value, lo: float = 0.0, hi: float = 1e12) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if lo <= number <= hi else None


def _mitre_ids(value) -> list:
    if isinstance(value, dict):
        value = value.get("id")
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return []
    out = []
    for item in value:
        ident = item.get("id") if isinstance(item, dict) else item
        text = str(ident).strip() if ident is not None else ""
        if text and len(text) <= 32:
            out.append(text)
    return out[:16]


def _zone(ip: str | None) -> str:
    if not ip:
        return "unknown"
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return "local"
    return "lan" if any(addr in net for net in INTERNAL_NETS) else "wan"


def load_asset_labels(path: Path | None = None) -> dict:
    labels = {}
    try:
        path = Path(path) if path else ASSET_LIST
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            value, label = line.split(":", 1)
            labels[value.strip()] = label.strip()
    except OSError:
        pass
    return labels


def dedupe_key(event: dict) -> str:
    """Documented key: source_type|rule|src|dst|dst_port|floor(epoch/60)."""
    ts = parse_ts(event.get("timestamp")) or datetime.now(timezone.utc)
    window = int(ts.timestamp()) // DEDUPE_WINDOW_S
    parts = [
        str(event.get("source_type") or ""),
        str(event.get("detection_rule_id") or ""),
        str(event.get("src_ip") or ""),
        str(event.get("dst_ip") or ""),
        "" if event.get("dst_port") is None else str(event.get("dst_port")),
        str(window),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


class Metrics:
    """Counters the mission asks for. Keyed by name, monotonic, cheap to copy."""

    def __init__(self):
        self.counts: Counter = Counter()

    def inc(self, name: str, n: int = 1) -> None:
        self.counts[name] += n

    def snapshot(self) -> dict:
        return dict(self.counts)


class Dedupe:
    """SQLite dedupe with the documented 24 h TTL. One writer per process."""

    def __init__(self, path, *, ttl_s: int = DEDUPE_TTL_S):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.ttl_s = ttl_s
        self.db = sqlite3.connect(self.path)
        self.db.executescript(
            "CREATE TABLE IF NOT EXISTS seen (key TEXT PRIMARY KEY, seen_at REAL NOT NULL);"
            "CREATE INDEX IF NOT EXISTS seen_at ON seen (seen_at);"
        )
        self.db.commit()
        self._last_prune = 0.0

    def _now(self, now) -> float:
        return float(now) if now is not None else datetime.now(timezone.utc).timestamp()

    def seen(self, key: str, *, now=None) -> bool:
        """True when this key was already accepted; inserts it otherwise."""
        t = self._now(now)
        if t - self._last_prune > 300:
            self.prune(now=t)
        inserted = self.db.execute(
            "INSERT OR IGNORE INTO seen (key, seen_at) VALUES (?, ?)", (key, t)
        ).rowcount
        self.db.commit()
        return inserted == 0

    def prune(self, *, now=None) -> int:
        t = self._now(now)
        removed = self.db.execute("DELETE FROM seen WHERE seen_at < ?",
                                  (t - self.ttl_s,)).rowcount
        self.db.commit()
        self._last_prune = t
        return removed

    def close(self) -> None:
        self.db.close()


class BoundedQueue:
    """Fixed-size FIFO. Overflow is backpressure: the caller is told, not blocked."""

    def __init__(self, maxlen: int):
        if maxlen <= 0:
            raise ValueError("maxlen must be positive")
        self.maxlen = maxlen
        self.items = deque(maxlen=maxlen)
        self.dropped = 0

    def put(self, item) -> bool:
        if len(self.items) >= self.maxlen:
            self.dropped += 1
            return False
        self.items.append(item)
        return True

    def get(self):
        return self.items.popleft() if self.items else None

    @property
    def full(self) -> bool:
        return len(self.items) >= self.maxlen

    def __len__(self) -> int:
        return len(self.items)


class Normalizer:
    """Record -> ``aegis.event.v1``. ``normalize`` returns None for a duplicate."""

    def __init__(self, dedupe: Dedupe | None = None, *, metrics: Metrics | None = None,
                 max_original: int = MAX_ORIGINAL_BYTES, asset_list=None):
        self.dedupe = dedupe
        self.metrics = metrics or Metrics()
        self.max_original = max_original
        self.assets = load_asset_labels(asset_list)

    # -- field coercion ----------------------------------------------------- #

    def _original(self, record: dict) -> dict:
        blob = json.dumps(record, sort_keys=True, ensure_ascii=False, default=str)
        if len(blob.encode("utf-8")) <= self.max_original:
            return {"data": record, "truncated": False}
        # The contract allows truncation, so the excerpt is cut until its
        # serialized form fits: escaping can inflate the text past the cap.
        cut = blob.encode("utf-8")[: self.max_original].decode("utf-8", "ignore")
        while cut and len(json.dumps(cut).encode("utf-8")) > self.max_original:
            cut = cut[: len(cut) - max(1, len(cut) // 16)]
        return {"data": cut, "truncated": True}

    def _raw_ref(self, raw_ref) -> dict:
        if not isinstance(raw_ref, dict) or not raw_ref.get("file"):
            raise Quarantine("raw_log_reference required")
        return {
            "file": str(raw_ref["file"]),
            "inode": _int(raw_ref.get("inode"), 0, 2**63 - 1) or 0,
            "offset": _int(raw_ref.get("offset"), 0, 2**63 - 1) or 0,
            "length": _int(raw_ref.get("length"), 0, 2**63 - 1) or 0,
        }

    # -- main --------------------------------------------------------------- #

    def normalize(self, record, *, source_type: str, raw_ref, source: dict | None = None,
                  event_type: str | None = None, now=None) -> dict | None:
        if not isinstance(record, dict):
            self.metrics.inc("quarantined")
            raise Quarantine("not a JSON object")
        if source_type not in SOURCE_TYPES:
            self.metrics.inc("quarantined")
            raise Quarantine(f"unknown source_type: {source_type}")
        schema = str(record.get("schema") or "")
        if schema and schema not in ("aegis.net.v1", "aegis.alert.v3", "aegis.event.v1"):
            self.metrics.inc("quarantined")
            raise Quarantine(f"unknown schema: {schema}")

        ts = parse_ts(record.get("ts") or record.get("timestamp") or record.get("forwarded_at"))
        if ts is None:
            self.metrics.inc("quarantined")
            raise Quarantine("missing timestamp")

        kind = str(record.get("kind") or "").lower()
        origin = str(record.get("origin") or source_type).lower()
        kind_type = KIND_TO_TYPE.get(kind) or ORIGIN_TO_TYPE.get(origin)
        if event_type is None:
            event_type = kind_type
        if event_type not in EVENT_TYPES:
            self.metrics.inc("quarantined")
            raise Quarantine(f"unmappable event_type: {event_type or kind or 'none'}")

        invalid = []
        src_ip = _ip(record.get("src_ip"))
        if record.get("src_ip") and src_ip is None:
            invalid.append("src_ip")
        dst_ip = _ip(record.get("dst_ip"))
        if record.get("dst_ip") and dst_ip is None:
            invalid.append("dst_ip")
        src_port = _int(record.get("src_port"), 0, 65535)
        if record.get("src_port") is not None and src_port is None:
            invalid.append("src_port")
        dst_port = _int(record.get("dst_port"), 0, 65535)
        if record.get("dst_port") is not None and dst_port is None:
            invalid.append("dst_port")

        event_id = str(record.get("event_id") or "").strip()
        if not event_id:
            anchor = str(record.get("ref") or "").strip()
            if not anchor:
                self.metrics.inc("quarantined")
                raise Quarantine("no event_id and no source reference")
            event_id = "evt-" + hashlib.sha256(
                f"{origin}|{anchor}|{iso(ts)}".encode("utf-8")).hexdigest()[:24]

        level = _int(record.get("level") if "level" in record else record.get("severity"),
                     0, 100)
        rule_id = record.get("detection_rule_id") or record.get("rule_id") or \
            record.get("signature_id")

        event = {
            "schema": SCHEMA,
            "event_id": event_id,
            "timestamp": iso(ts),
            "ingested_at": iso(_utc(now)),
            "source": {
                "product": str((source or {}).get("product") or origin),
                "instance": (source or {}).get("instance"),
                "agent_id": (source or {}).get("agent_id"),
                "agent_name": (source or {}).get("agent_name"),
                "timestamp": str(record.get("ts") or record.get("timestamp") or ""),
            },
            "source_type": source_type,
            "event_type": event_type,
            "severity": {"level": level or 0, "label": _label(level or 0)},
            "raw_log_reference": self._raw_ref(raw_ref),
            "original_event": self._original(record),
        }
        if invalid:
            event["field_invalid"] = invalid
            self.metrics.inc("field_invalid", len(invalid))
        if dst_port is not None:
            event["dst_port"] = dst_port
        if dst_ip:
            event["network_zone"] = _zone(dst_ip)
        if src_port is not None:
            event["src_port"] = src_port
        for name, value in (("src_ip", src_ip), ("dst_ip", dst_ip),
                            ("protocol", record.get("proto")),
                            ("hostname", record.get("hostname")),
                            ("username", record.get("username")),
                            ("process_name", record.get("process_name")),
                            ("process_id", _int(record.get("process_id"), 0, 2**31)),
                            ("asset_id", self.assets.get(dst_ip or "")),
                            ("detection_rule_id", rule_id),
                            ("confidence", record.get("confidence")),
                            ("verdict", record.get("verdict")),
                            ("enrichment_status", record.get("enrichment_status")),
                            ("correlation", record.get("correlation")),
                            ("ti", record.get("ti"))):
            if value is not None and value != "":
                event[name] = value
        # Network fields the detectors need. Additive under the contract's
        # versioning rule; absent values stay absent, never zero-filled.
        kind = _text(record.get("kind"), 32)
        if kind:
            event["kind"] = kind.lower()
        for name, value in (("app", _text(record.get("app"), 64)),
                            ("domain", _text(record.get("domain"), 253)),
                            ("uri", _text(record.get("uri"), 2048)),
                            ("method", _text(record.get("method"), 16)),
                            ("signature", _text(record.get("signature"), 512))):
            if value:
                event[name] = value.lower() if name == "domain" else value
        for name in ("bytes_out", "bytes_in"):
            value = _int(record.get(name), 0, 2**63 - 1)
            if value is not None:
                event[name] = value
        duration = _float(record.get("duration"))
        if duration is not None:
            event["duration"] = duration
        auth = record.get("auth_outcome") or record.get("auth")
        if auth in AUTH_OUTCOMES:
            event["auth_outcome"] = auth
        signature_id = record.get("signature_id")
        if isinstance(signature_id, int) and not isinstance(signature_id, bool):
            event["signature_id"] = signature_id
        elif signature_id not in (None, ""):
            text = _text(signature_id, 64)
            if text:
                event["signature_id"] = text
        mitre = _mitre_ids(record.get("mitre") or record.get("mitre_technique"))
        if mitre:
            event["mitre_technique"] = mitre
        if event.get("verdict") and event["verdict"] not in VERDICTS:
            event.pop("verdict")
        if event.get("enrichment_status") and event["enrichment_status"] not in ENRICH_STATES:
            event.pop("enrichment_status")
        if "mitre_technique" not in event and "mitre_technique" in record:
            event["mitre_technique"] = list(record["mitre_technique"] or [])

        if self.dedupe is not None and self.dedupe.seen(dedupe_key(event), now=now):
            self.metrics.inc("duplicates")
            return None
        self.metrics.inc("accepted")
        return event

    def to_detection_input(self, event: dict) -> dict:
        """Reverse the mapping so the same detectors can read ``aegis.event.v1``.

        Only implemented fields are copied; a missing field stays missing so a
        detector cannot act on a zero that was never observed.
        """
        original = (event.get("original_event") or {}).get("data")
        if not isinstance(original, dict):
            original = {}
        source = event.get("source") or {}
        mapped = {
            "schema": "aegis.net.v1",
            "ref": original.get("ref") or event.get("event_id"),
            "ts": event.get("timestamp"),
            "origin": source.get("product"),
            "kind": event.get("kind") or event.get("event_type"),
            "src_ip": event.get("src_ip"),
            "src_port": event.get("src_port"),
            "dst_ip": event.get("dst_ip"),
            "dst_port": event.get("dst_port"),
            "proto": event.get("protocol"),
            "app": event.get("app"),
            "bytes_out": event.get("bytes_out"),
            "bytes_in": event.get("bytes_in"),
            "duration": event.get("duration"),
            "signature_id": event.get("signature_id"),
            "signature": event.get("signature"),
            "severity": (event.get("severity") or {}).get("level"),
            "rule_id": event.get("detection_rule_id"),
            "domain": event.get("domain"),
            "uri": event.get("uri"),
            "method": event.get("method"),
            "auth": event.get("auth_outcome"),
            "mitre": list(event.get("mitre_technique") or []),
        }
        return {key: value for key, value in mapped.items() if value is not None}
