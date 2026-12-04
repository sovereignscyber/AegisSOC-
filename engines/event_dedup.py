"""Consumer-side event identity for the AegisSOC feed (K31).

Why this exists: the feed producer (`tools/aegis-triage.py` and
`tools/triage-host.py`) is frozen and, as observed on 2026-11-18, can append two
different records under the same ``event_id``. Downstream (correlation, AI,
incidents) must never see two different "facts" sharing one identity, and the
second fact must not be destroyed either. So the decision is made here, on the
consumer side, without touching the producer.

The rule is the one the mission asked for:

* same ``event_id`` + same payload hash  -> ``duplicate``   (drop, count)
* same ``event_id`` + different hash     -> ``conflict``    (quarantine both,
  keep the first as accepted, never overwrite)
* unparseable / no ``event_id``          -> ``malformed``   (quarantine raw)

``payload_sha256`` is the SHA-256 of the canonical JSON of the whole record
(sorted keys, no extra whitespace, unicode preserved). Canonicalizing means a
producer that merely re-serializes the same event in a different key order is a
duplicate, not a conflict; any real field change is a conflict.

Durability: SQLite in WAL with ``synchronous=FULL``, one commit per decision,
one writer per store. The quarantine is an append-only JSONL export of the same
rows, reconciled on open, so a crash between the commit and the file write
loses nothing and replays nothing.

Stdlib only. No network. No daemon.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ACCEPTED = "accepted"
DUPLICATE = "duplicate"
CONFLICT = "conflict"
MALFORMED = "malformed"

CONFLICT_REASON = "same event_id, different payload"
RAW_CAP = 8192


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def canonical(record: dict) -> str:
    """Stable serialization used for hashing. Key order and spacing are not identity."""
    return json.dumps(record, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)


def payload_sha256(record: dict) -> str:
    return hashlib.sha256(canonical(record).encode("utf-8")).hexdigest()


def _text(raw) -> str:
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace")
    if isinstance(raw, str):
        return raw
    return canonical(raw)


@dataclass(frozen=True)
class Decision:
    """What happened to one input record. ``kind`` is the only field to branch on."""

    kind: str
    event_id: str | None = None
    payload_sha256: str | None = None
    seq: int | None = None          # accepted only: 1-based acceptance order
    reason: str | None = None       # conflict/malformed only
    existing_sha256: str | None = None  # conflict only: the accepted payload

    def __bool__(self) -> bool:
        return self.kind == ACCEPTED


class EventDeduplicator:
    """Persistent (event_id, payload_sha256) identity store.

    ``apply()`` never raises for bad input: it returns a ``Decision``. It does
    raise for storage failure, because silently continuing without durability
    is worse than stopping.
    """

    def __init__(self, db_path, quarantine_path=None, *, fsync: bool = True):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.quarantine_path = (Path(quarantine_path) if quarantine_path
                                else self.db_path.with_name("quarantine.jsonl"))
        self.quarantine_path.parent.mkdir(parents=True, exist_ok=True)
        self.fsync = fsync
        self.metrics: Counter = Counter()
        self.db = sqlite3.connect(self.db_path, timeout=30)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS accepted (
                event_id       TEXT PRIMARY KEY,
                payload_sha256 TEXT NOT NULL,
                seq            INTEGER NOT NULL UNIQUE,
                first_seen_at  TEXT NOT NULL,
                line_no        INTEGER
            );
            CREATE TABLE IF NOT EXISTS quarantine (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                kind            TEXT NOT NULL,
                fingerprint     TEXT NOT NULL,
                event_id        TEXT,
                payload_sha256  TEXT,
                existing_sha256 TEXT,
                reason          TEXT NOT NULL,
                raw             TEXT,
                record_json     TEXT,
                line_no         INTEGER,
                detected_at     TEXT NOT NULL,
                exported        INTEGER NOT NULL DEFAULT 0,
                UNIQUE (kind, fingerprint)
            );
            CREATE INDEX IF NOT EXISTS quarantine_pending ON quarantine (exported);
            """
        )
        self.db.commit()
        self._export_pending()

    # -- input handling ------------------------------------------------------ #

    @staticmethod
    def _parse(raw) -> tuple[dict | None, str | None]:
        if isinstance(raw, dict):
            return raw, None
        text = _text(raw).strip()
        if not text:
            return None, "empty record"
        try:
            value = json.loads(text)
        except json.JSONDecodeError as exc:
            return None, f"invalid json: {exc.msg}"
        if not isinstance(value, dict):
            return None, "not a json object"
        return value, None

    def _quarantine(self, *, kind: str, fingerprint: str, reason: str, raw: str,
                    event_id=None, sha=None, existing=None, record=None,
                    line_no=None) -> None:
        clipped = raw[:RAW_CAP]
        self.db.execute(
            "INSERT OR IGNORE INTO quarantine (kind, fingerprint, event_id,"
            " payload_sha256, existing_sha256, reason, raw, record_json, line_no,"
            " detected_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (kind, fingerprint, event_id, sha, existing, reason, clipped,
             canonical(record) if record is not None else None, line_no, _now()),
        )
        self.db.commit()
        self._export_pending()

    def _export_pending(self) -> int:
        rows = self.db.execute(
            "SELECT id, kind, event_id, payload_sha256, existing_sha256, reason,"
            " raw, record_json, line_no, detected_at FROM quarantine"
            " WHERE exported = 0 ORDER BY id"
        ).fetchall()
        if not rows:
            return 0
        with self.quarantine_path.open("a", encoding="utf-8") as fh:
            for (qid, kind, event_id, sha, existing, reason, raw, record_json,
                 line_no, detected_at) in rows:
                line = {
                    "quarantine_id": qid,
                    "kind": kind,
                    "reason": reason,
                    "event_id": event_id,
                    "payload_sha256": sha,
                    "existing_sha256": existing,
                    "detected_at": detected_at,
                    "line_no": line_no,
                    "raw": raw,
                    "raw_truncated": bool(raw) and len(raw) >= RAW_CAP,
                    "record": json.loads(record_json) if record_json else None,
                }
                fh.write(json.dumps(line, ensure_ascii=False) + "\n")
            fh.flush()
            if self.fsync:
                os.fsync(fh.fileno())
        self.db.executemany("UPDATE quarantine SET exported = 1 WHERE id = ?",
                            [(row[0],) for row in rows])
        self.db.commit()
        self.metrics["quarantined"] += len(rows)
        return len(rows)

    # -- the decision -------------------------------------------------------- #

    def apply(self, raw, *, line_no: int | None = None) -> Decision:
        record, problem = self._parse(raw)
        text = _text(raw)
        if record is None:
            self.metrics["malformed"] += 1
            self._quarantine(kind=MALFORMED,
                             fingerprint=hashlib.sha256(text.encode("utf-8")).hexdigest(),
                             reason=problem or "unparseable", raw=text, line_no=line_no)
            return Decision(MALFORMED, reason=problem)

        event_id = str(record.get("event_id") or "").strip()
        if not event_id:
            self.metrics["malformed"] += 1
            self._quarantine(kind=MALFORMED,
                             fingerprint=hashlib.sha256(text.encode("utf-8")).hexdigest(),
                             reason="missing event_id", raw=text, line_no=line_no)
            return Decision(MALFORMED, reason="missing event_id")

        sha = payload_sha256(record)
        row = self.db.execute(
            "SELECT payload_sha256, seq FROM accepted WHERE event_id = ?",
            (event_id,),
        ).fetchone()

        if row is None:
            try:
                seq = self.db.execute(
                    "SELECT COALESCE(MAX(seq), 0) + 1 FROM accepted").fetchone()[0]
                self.db.execute(
                    "INSERT INTO accepted (event_id, payload_sha256, seq,"
                    " first_seen_at, line_no) VALUES (?,?,?,?,?)",
                    (event_id, sha, seq, _now(), line_no),
                )
                self.db.commit()
            except sqlite3.IntegrityError:
                # Another process won the insert. Re-read and decide against it.
                self.db.rollback()
                row = self.db.execute(
                    "SELECT payload_sha256, seq FROM accepted WHERE event_id = ?",
                    (event_id,)).fetchone()
                if row is None:
                    raise
            else:
                self.metrics["accepted"] += 1
                return Decision(ACCEPTED, event_id, sha, seq=seq)

        existing_sha, seq = row
        if existing_sha == sha:
            self.metrics["duplicate"] += 1
            return Decision(DUPLICATE, event_id, sha, seq=seq)

        self.metrics["conflict"] += 1
        self._quarantine(kind=CONFLICT, fingerprint=sha, reason=CONFLICT_REASON,
                         raw=text, event_id=event_id, sha=sha,
                         existing=existing_sha, record=record, line_no=line_no)
        return Decision(CONFLICT, event_id, sha, seq=seq, reason=CONFLICT_REASON,
                        existing_sha256=existing_sha)

    # -- streams and files ---------------------------------------------------- #

    def ingest_stream(self, lines, *, accepted_path=None) -> dict:
        """Apply an iterable of raw lines, preserving order.

        Accepted raw lines are appended to ``accepted_path`` (if given) exactly
        as they arrived, in acceptance order, flushed and fsynced per line.
        """
        stats: Counter = Counter()
        first_seq = last_seq = None
        sink = None
        try:
            if accepted_path is not None:
                out = Path(accepted_path)
                out.parent.mkdir(parents=True, exist_ok=True)
                sink = out.open("a", encoding="utf-8")
            for index, item in enumerate(lines, start=1):
                # An item may carry the true file line number: (line_no, raw).
                line_no, raw = item if isinstance(item, tuple) else (index, item)
                text = _text(raw)
                decision = self.apply(text, line_no=line_no)
                stats[decision.kind] += 1
                if decision:
                    if sink is not None:
                        sink.write(text.rstrip("\r\n") + "\n")
                        sink.flush()
                        if self.fsync:
                            os.fsync(sink.fileno())
                    first_seq = decision.seq if first_seq is None else first_seq
                    last_seq = decision.seq
        finally:
            if sink is not None:
                sink.close()
        return {
            "accepted": stats[ACCEPTED],
            "duplicate": stats[DUPLICATE],
            "conflict": stats[CONFLICT],
            "malformed": stats[MALFORMED],
            "first_seq": first_seq,
            "last_seq": last_seq,
        }

    def ingest_file(self, path, *, accepted_path=None) -> dict:
        with Path(path).open("r", encoding="utf-8", errors="replace") as fh:
            lines = ((number, line.strip()) for number, line in enumerate(fh, start=1)
                     if line.strip())
            return self.ingest_stream(lines, accepted_path=accepted_path)

    # -- reporting ------------------------------------------------------------ #

    def verify(self) -> dict:
        """Re-hash every quarantined conflict; prove the evidence still matches."""
        errors = []
        checked = 0
        for qid, event_id, sha, existing, record_json in self.db.execute(
                "SELECT id, event_id, payload_sha256, existing_sha256, record_json"
                " FROM quarantine WHERE kind = ?", (CONFLICT,)):
            checked += 1
            if not record_json:
                errors.append(f"q{qid}: conflict without a preserved record")
                continue
            record = json.loads(record_json)
            if payload_sha256(record) != sha:
                errors.append(f"q{qid}: preserved record does not match payload_sha256")
            if sha == existing:
                errors.append(f"q{qid}: conflict stored identical payloads")
            if str(record.get("event_id") or "") != str(event_id or ""):
                errors.append(f"q{qid}: preserved record event_id mismatch")
        return {"ok": not errors, "checked": checked, "errors": errors}

    def stats(self) -> dict:
        accepted, max_seq = self.db.execute(
            "SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM accepted").fetchone()
        conflicts, malformed, pending = self.db.execute(
            "SELECT SUM(kind = ?), SUM(kind = ?), SUM(exported = 0) FROM quarantine",
            (CONFLICT, MALFORMED)).fetchone()
        return {
            "accepted": accepted,
            "last_seq": max_seq,
            "conflict": conflicts or 0,
            "malformed": malformed or 0,
            "quarantine_pending_export": pending or 0,
            "quarantine_path": str(self.quarantine_path),
        }

    def close(self) -> None:
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Consumer-side feed dedup (K31)")
    parser.add_argument("--feed", required=True, help="input JSONL feed")
    parser.add_argument("--db", required=True, help="identity store (SQLite)")
    parser.add_argument("--quarantine", default=None, help="quarantine JSONL path")
    parser.add_argument("--accepted", default=None, help="append accepted records here")
    parser.add_argument("--verify", action="store_true", help="verify quarantine integrity")
    args = parser.parse_args(argv)

    with EventDeduplicator(args.db, args.quarantine) as dedup:
        report = dedup.ingest_file(args.feed, accepted_path=args.accepted)
        report["store"] = dedup.stats()
        if args.verify:
            report["verify"] = dedup.verify()
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if (not args.verify or report["verify"]["ok"]) else 1


if __name__ == "__main__":
    sys.exit(main())
