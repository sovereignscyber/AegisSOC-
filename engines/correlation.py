"""Cross-source incident correlation for AegisSOC.

Input is the normalized ``aegis.event.v1`` record produced by
``event_schema.Normalizer``. Output is an ``aegis.incident.v1`` dict that names
every contributing event, in order, with its evidence intact.

What this module is not:

* it is not a second detection engine. A stage fires on a rule id or on fields
  that detection already produced; it never re-parses raw logs;
* it is not the incident store of record. ``soar.py`` owns the 11-state
  lifecycle. This store records the *correlation* (which events belong
  together, and in what order) and hands ``incident_id`` to SOAR;
* it is not allowed to guess. An event that matches no stage is counted, never
  forced into an incident.

A stage completes only if every earlier stage completed first, within one
window, for the same subject, and with distinct events. That is what stops a
single alert from becoming an "attack chain".
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from event_schema import _label as severity_label
from netdetect import iso, parse_ts

SCHEMA = "aegis.incident.v1"
MAX_PARTIALS_PER_CHAIN = 256       # bounded state: the oldest is evicted
ANY = "*"                          # `where` value: field must be present and non-empty

# Tactic names are declared here, where the detection design lives; techniques
# come from the events themselves. Nothing is attributed to an event that did
# not carry it.
TACTICS = {
    "credential_access": "TA0006", "initial_access": "TA0001",
    "execution": "TA0002", "persistence": "TA0003",
    "privilege_escalation": "TA0004", "defense_evasion": "TA0005",
    "discovery": "TA0007", "lateral_movement": "TA0008",
    "collection": "TA0009", "command_and_control": "TA0011",
    "exfiltration": "TA0010", "impact": "TA0040",
    "reconnaissance": "TA0043",
}


@dataclass(frozen=True)
class Stage:
    name: str
    rule_ids: frozenset = frozenset()
    where: dict = field(default_factory=dict)
    min_count: int = 1
    tactic: str = ""
    what: str = ""

    def matches(self, event: dict) -> bool:
        rule = str(event.get("detection_rule_id") or "")
        if self.rule_ids and rule in self.rule_ids:
            return True
        if not self.where:
            return False
        for key, expected in self.where.items():
            value = event.get(key)
            if expected is ANY:
                if value in (None, "", [], {}):
                    return False
            elif value != expected:
                return False
        return True


@dataclass(frozen=True)
class Chain:
    chain_id: str
    title: str
    stages: tuple
    window_s: int = 1800
    subject_fields: tuple = ("hostname", "dst_ip", "src_ip")
    link_fields: tuple = ("hostname", "src_ip", "dst_ip", "username", "domain")
    base_level: int = 10

    def __post_init__(self):
        if len(self.stages) < 2:
            raise ValueError(f"{self.chain_id}: a chain needs at least two stages")


@dataclass
class _Partial:
    subject: str
    t0: datetime
    last_ts: datetime
    stage_index: int = 0
    hits: int = 0
    events: list = field(default_factory=list)
    links: set = field(default_factory=set)


def _links(event: dict, fields) -> set:
    out = set()
    for name in fields:
        value = event.get(name)
        if value not in (None, "", [], {}):
            out.add(f"{name}={value}")
    return out


def _subject(event: dict, fields) -> str:
    for name in fields:
        value = event.get(name)
        if value not in (None, "", [], {}):
            return f"{name}={value}"
    return f"event={event.get('event_id')}"


def _level(events, chain: Chain) -> dict:
    level = max([chain.base_level] + [int((e.get("severity") or {}).get("level") or 0)
                                     for e in events])
    # Progression is evidence: every extra completed stage raises the score.
    score = min(15, level + 2 * (len(chain.stages) - 1))
    return {"level": score, "label": severity_label(score)}


def _ref(event: dict, stage: Stage, t0: datetime) -> dict:
    ts = parse_ts(event.get("timestamp")) or t0
    return {
        "event_id": event.get("event_id"),
        "timestamp": event.get("timestamp"),
        "stage": stage.name,
        "stage_what": stage.what,
        "rule_id": event.get("detection_rule_id"),
        "source": (event.get("source") or {}).get("product") or event.get("source_type"),
        "event_type": event.get("event_type"),
        "level": (event.get("severity") or {}).get("level"),
        "offset_s": round((ts - t0).total_seconds(), 3),
        "payload_sha256": event.get("payload_sha256"),
    }


class CorrelationStore:
    """SQLite correlation store. One writer. Evidence is stored with the link."""

    def __init__(self, path=None):
        self.path = None if path in (None, ":memory:") else Path(path)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.path) if self.path else ":memory:", timeout=30)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id     TEXT PRIMARY KEY,
                chain_id        TEXT NOT NULL,
                correlation_key TEXT NOT NULL UNIQUE,
                status          TEXT NOT NULL,
                level           INTEGER NOT NULL,
                label           TEXT NOT NULL,
                first_seen      TEXT NOT NULL,
                last_seen       TEXT NOT NULL,
                subject         TEXT NOT NULL,
                incident_json   TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_events (
                incident_id TEXT NOT NULL,
                seq         INTEGER NOT NULL,
                event_id    TEXT,
                event_ts    TEXT,
                stage       TEXT NOT NULL,
                rule_id     TEXT,
                source      TEXT,
                event_json  TEXT NOT NULL,
                PRIMARY KEY (incident_id, seq)
            );
            CREATE INDEX IF NOT EXISTS incident_events_by_id
                ON incident_events (event_id);
            """
        )
        self.db.commit()

    def seen(self, correlation_key: str) -> bool:
        return self.db.execute(
            "SELECT 1 FROM incidents WHERE correlation_key = ?",
            (correlation_key,)).fetchone() is not None

    def save(self, incident: dict, events: list[dict]) -> None:
        self.db.execute(
            "INSERT INTO incidents (incident_id, chain_id, correlation_key, status,"
            " level, label, first_seen, last_seen, subject, incident_json)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (incident["incident_id"], incident["chain_id"],
             incident["correlation_key"], incident["status"],
             incident["severity"]["level"], incident["severity"]["label"],
             incident["first_seen"], incident["last_seen"],
             incident["subject"], json.dumps(incident, ensure_ascii=False)),
        )
        for seq, event in enumerate(events, start=1):
            ref = incident["events"][seq - 1]
            self.db.execute(
                "INSERT INTO incident_events (incident_id, seq, event_id, event_ts,"
                " stage, rule_id, source, event_json) VALUES (?,?,?,?,?,?,?,?)",
                (incident["incident_id"], seq, ref["event_id"], ref["timestamp"],
                 ref["stage"], ref["rule_id"], ref["source"],
                 json.dumps(event, ensure_ascii=False)),
            )
        self.db.commit()

    def get(self, incident_id: str) -> dict | None:
        row = self.db.execute(
            "SELECT incident_json FROM incidents WHERE incident_id = ?",
            (incident_id,)).fetchone()
        if row is None:
            return None
        incident = json.loads(row[0])
        incident["evidence"] = [
            json.loads(r[0]) for r in self.db.execute(
                "SELECT event_json FROM incident_events WHERE incident_id = ?"
                " ORDER BY seq", (incident_id,))]
        return incident

    def list(self, limit: int = 50) -> list[dict]:
        return [json.loads(r[0]) for r in self.db.execute(
            "SELECT incident_json FROM incidents ORDER BY first_seen DESC LIMIT ?",
            (limit,))]

    def stats(self) -> dict:
        total = self.db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        by_chain = dict(self.db.execute(
            "SELECT chain_id, COUNT(*) FROM incidents GROUP BY chain_id").fetchall())
        links = self.db.execute("SELECT COUNT(*) FROM incident_events").fetchone()[0]
        return {"incidents": total, "by_chain": by_chain, "event_links": links}

    def close(self) -> None:
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class Correlator:
    """Feeds events through every chain; emits an incident when a chain completes."""

    def __init__(self, chains=None, store: CorrelationStore | None = None):
        self.chains = tuple(chains if chains is not None else CHAINS)
        self.store = store or CorrelationStore()
        # shortcut: in-flight partial chains live in memory only; a restart drops
        # them, completed incidents are persisted. Add a partials table if chains
        # must survive a restart.
        self.state: dict = {}          # chain_id -> {subject: [_Partial]}
        self.metrics = {"events": 0, "matched": 0, "incidents": 0,
                        "suppressed": 0, "expired": 0, "evicted": 0}

    # -- internal ------------------------------------------------------------ #

    def _sweep(self, chain: Chain, now: datetime) -> None:
        bucket = self.state.get(chain.chain_id)
        if not bucket:
            return
        for subject, partials in list(bucket.items()):
            kept = [p for p in partials
                    if (now - p.t0).total_seconds() <= chain.window_s]
            self.metrics["expired"] += len(partials) - len(kept)
            if kept:
                bucket[subject] = kept
            else:
                del bucket[subject]

    def _candidates(self, chain: Chain, event: dict, event_links: set) -> list[_Partial]:
        bucket = self.state.get(chain.chain_id, {})
        now = parse_ts(event.get("timestamp")) or datetime.now(timezone.utc)
        self._sweep(chain, now)
        found = []
        for partials in bucket.values():
            for p in partials:
                if p.links & event_links:
                    found.append(p)
        found.sort(key=lambda p: p.last_ts)
        return found

    def _start(self, chain: Chain, event: dict, ts: datetime, links: set) -> _Partial:
        bucket = self.state.setdefault(chain.chain_id, {})
        subject = _subject(event, chain.subject_fields)
        if len(bucket) >= MAX_PARTIALS_PER_CHAIN and subject not in bucket:
            oldest = min(bucket, key=lambda s: min(p.t0 for p in bucket[s]))
            del bucket[oldest]
            self.metrics["evicted"] += 1
        partials = bucket.setdefault(subject, [])
        p = _Partial(subject=subject, t0=ts, last_ts=ts, links=set(links))
        partials.append(p)
        return p

    def _incident(self, chain: Chain, partial: _Partial) -> dict:
        first = partial.events[0]
        t0 = parse_ts(first.get("timestamp")) or partial.t0
        refs = [_ref(e, chain.stages[i], t0) for i, e in enumerate(partial.events)]
        techniques = sorted({t for e in partial.events
                             for t in (e.get("mitre_technique") or [])})
        tactics = []
        for stage in chain.stages:
            if stage.tactic and stage.tactic not in tactics:
                tactics.append(stage.tactic)
        hosts, accounts, indicators = [], [], []
        for e in partial.events:
            for key, sink in (("hostname", hosts), ("asset_id", hosts),
                              ("username", accounts)):
                value = e.get(key)
                if value and value not in sink:
                    sink.append(value)
            for key in ("src_ip", "dst_ip", "domain"):
                value = e.get(key)
                if value and value not in indicators:
                    indicators.append(value)
        bucket = int(t0.timestamp()) // max(1, chain.window_s)
        key = f"{chain.chain_id}|{partial.subject}|{bucket}"
        severity = _level(partial.events, chain)
        return {
            "schema": SCHEMA,
            "incident_id": "inc-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16],
            "correlation_key": key,
            "chain_id": chain.chain_id,
            "title": chain.title,
            "status": "new",
            "severity": severity,
            "first_seen": first.get("timestamp"),
            "last_seen": partial.events[-1].get("timestamp"),
            "duration_s": round((parse_ts(partial.events[-1].get("timestamp")) - t0)
                                .total_seconds(), 3),
            "subject": partial.subject,
            "subjects": {"hosts": hosts, "accounts": accounts, "indicators": indicators},
            "sources": sorted({r["source"] for r in refs if r["source"]}),
            "mitre": {
                "techniques": techniques,
                "tactics": [{"name": t, "id": TACTICS.get(t, "")} for t in tactics],
            },
            "stages": [{"name": s.name, "what": s.what, "rule_ids": sorted(s.rule_ids),
                        "min_count": s.min_count, "tactic": s.tactic}
                       for s in chain.stages],
            "events": refs,
            "contributing_event_ids": [r["event_id"] for r in refs],
            "timeline": [{"ts": r["timestamp"], "offset_s": r["offset_s"],
                          "stage": r["stage"], "event_id": r["event_id"],
                          "rule_id": r["rule_id"], "source": r["source"],
                          "what": r["stage_what"]} for r in refs],
            "evidence_preserved": True,
        }

    # -- public --------------------------------------------------------------- #

    def add(self, event: dict) -> list[dict]:
        """One normalized event in; zero or one incidents out.

        Returns a list only for signature stability. A suppressed duplicate is
        returned with ``status='duplicate'`` and no new store row.
        """
        ts = parse_ts(event.get("timestamp"))
        if ts is None:
            return []
        self.metrics["events"] += 1
        event_links = _links(event, tuple({f for c in self.chains
                                           for f in c.link_fields}))
        emitted = []
        for chain in self.chains:
            matched = False
            for partial in self._candidates(chain, event, event_links):
                if any(e.get("event_id") == event.get("event_id")
                       for e in partial.events):
                    continue
                if ts < partial.last_ts:
                    continue          # out of order: never rewrite a timeline
                stage = chain.stages[partial.stage_index]
                if not stage.matches(event):
                    continue
                matched = True
                partial.hits += 1
                if partial.hits < stage.min_count:
                    partial.last_ts = ts
                    break
                partial.events.append(event)
                partial.links |= event_links
                partial.last_ts = ts
                partial.stage_index += 1
                partial.hits = 0
                if partial.stage_index == len(chain.stages):
                    incident = self._incident(chain, partial)
                    self._emit(incident, partial.events)
                    self.state[chain.chain_id][partial.subject].remove(partial)
                    emitted.append(incident)
                break
            if matched:
                self.metrics["matched"] += 1
                continue
            if chain.stages[0].matches(event):
                self.metrics["matched"] += 1
                partial = self._start(chain, event, ts, event_links)
                stage = chain.stages[0]
                partial.hits = 1
                if partial.hits >= stage.min_count:
                    partial.events.append(event)
                    partial.links = set(event_links)
                    partial.last_ts = ts
                    partial.stage_index = 1
                    partial.hits = 0
                    if partial.stage_index == len(chain.stages):
                        incident = self._incident(chain, partial)
                        self._emit(incident, partial.events)
                        self.state[chain.chain_id][partial.subject].remove(partial)
                        emitted.append(incident)
        return emitted

    def _emit(self, incident: dict, events: list[dict]) -> None:
        if self.store.seen(incident["correlation_key"]):
            self.metrics["suppressed"] += 1
            incident["status"] = "duplicate"
            incident["duplicate_of"] = incident["incident_id"]
            return
        self.store.save(incident, events)
        self.metrics["incidents"] += 1

    def drain(self) -> None:
        """Drop in-flight partial chains (end of a replay). Does not emit."""
        self.state.clear()


# --------------------------------------------------------------------------- #
# The four scenarios the mission named, expressed against real rule ids.
# --------------------------------------------------------------------------- #

CHAINS = (
    Chain(
        chain_id="ssh-compromise",
        title="SSH brute force succeeded, then privilege escalation and execution",
        window_s=1800,
        subject_fields=("hostname", "dst_ip", "src_ip"),
        base_level=12,
        stages=(
            Stage("ssh_failures", frozenset({"100100", "100101", "100105"}),
                  {"auth_outcome": "failure"}, min_count=3,
                  tactic="credential_access", what="repeated authentication failures"),
            Stage("ssh_success", frozenset({"100102", "100104", "100106", "100107"}),
                  {"auth_outcome": "success"},
                  tactic="initial_access", what="successful login"),
            Stage("sudo", frozenset({"100302"}), {"process_name": "sudo"},
                  tactic="privilege_escalation", what="privilege escalation"),
            Stage("suspicious_command",
                  frozenset({"100315", "100308", "100309", "100300", "100301", "100304"}),
                  {"process_name": ANY},
                  tactic="execution", what="suspicious command or credential access"),
        ),
    ),
    Chain(
        chain_id="scan-to-c2",
        title="Reconnaissance, suspicious connection, then confirmed C2 traffic",
        window_s=1800,
        subject_fields=("hostname", "src_ip"),
        base_level=10,
        stages=(
            Stage("scan", frozenset({"101003", "100651", "100606", "100621", "100602"}),
                  {"signature": ANY}, tactic="discovery", what="port scan / reconnaissance"),
            Stage("suspicious_connection",
                  frozenset({"100603", "101002", "101004", "101031"}),
                  {"duration": ANY}, tactic="command_and_control",
                  what="long or suspicious outbound connection"),
            Stage("malicious_outbound",
                  frozenset({"100601", "100604", "100920", "100921", "100922", "101001"}),
                  {"bytes_out": ANY}, tactic="exfiltration",
                  what="C2 / exfiltration / malicious indicator"),
        ),
    ),
    Chain(
        chain_id="web-to-outbound",
        title="Web enumeration, injection attempt, process activity, then outbound traffic",
        window_s=1800,
        subject_fields=("hostname", "dst_ip"),
        base_level=10,
        stages=(
            Stage("web_enumeration", frozenset({"100411", "100406", "100405", "101021",
                                               "100621"}),
                  {"uri": ANY}, tactic="reconnaissance", what="web scanning / enumeration"),
            Stage("web_injection",
                  frozenset({"100400", "100401", "100402", "100403", "100404", "100407"}),
                  {"method": ANY}, tactic="initial_access", what="injection / traversal attempt"),
            Stage("process", frozenset({"101212", "100310", "100312", "100308", "100309"}),
                  {"process_name": ANY}, tactic="execution",
                  what="process or persistence change after a web attack"),
            Stage("outbound", frozenset({"100601", "100603", "101001", "100922",
                                         "101002", "100604"}),
                  {"bytes_out": ANY}, tactic="exfiltration", what="outbound connection"),
        ),
    ),
    Chain(
        chain_id="powershell-persistence-c2",
        title="Suspicious PowerShell, persistence, then network callback",
        window_s=1800,
        subject_fields=("hostname", "asset_id"),
        base_level=12,
        stages=(
            Stage("powershell", frozenset({"100702", "101223", "100706", "100703",
                                           "101229"}),
                  {"event_type": "process"}, tactic="execution",
                  what="suspicious PowerShell / LOLBin execution"),
            Stage("persistence", frozenset({"101219", "101214", "101215", "101216",
                                            "101218", "100725", "100724", "101201",
                                            "101202", "101230"}),
                  {"event_type": "config"}, tactic="persistence",
                  what="persistence established"),
            Stage("network", frozenset({"101227", "100601", "100603", "101001",
                                        "101002", "100922"}),
                  {"domain": ANY}, tactic="command_and_control",
                  what="suspicious network connection"),
        ),
    ),
)


def correlate(events, store: CorrelationStore | None = None) -> dict:
    """Convenience replay: all incidents plus counters. Used by tests and the CLI."""
    engine = Correlator(store=store)
    incidents = []
    for event in events:
        incidents.extend(engine.add(event))
    return {"incidents": incidents, "metrics": dict(engine.metrics),
            "store": engine.store.stats()}


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Correlate aegis.event.v1 JSONL")
    parser.add_argument("events", help="normalized event JSONL")
    parser.add_argument("--db", default=None, help="correlation store (default: memory)")
    parser.add_argument("--out", default=None, help="write incidents here (JSONL)")
    args = parser.parse_args(argv)

    with open(args.events, "r", encoding="utf-8", errors="replace") as fh:
        events = [json.loads(line) for line in fh if line.strip()]
    with CorrelationStore(args.db) as store:
        report = correlate(events, store)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as out:
                for incident in report["incidents"]:
                    out.write(json.dumps(incident, ensure_ascii=False) + "\n")
    print(json.dumps({"metrics": report["metrics"], "store": report["store"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
