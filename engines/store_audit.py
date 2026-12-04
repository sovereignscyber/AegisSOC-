#!/usr/bin/env python3
"""Data-integrity audit for the AegisSOC stores.

Proves or disproves the claims that matter before and after the single-writer
cutover: no duplicate events, one verdict per event, no orphan records, no
unscored alerts, no corrupted text.

Exit code 1 when a hard invariant fails, so it can gate a deployment.

    python engines/store_audit.py
    python engines/store_audit.py --json
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STORE = ROOT / "triage-data"


def rows(path: Path) -> tuple[list[dict], int]:
    out, bad = [], 0
    if not path.exists():
        return out, bad
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            bad += 1
    return out, bad


def audit(store: Path) -> dict:
    feed, feed_bad = rows(store / "feed.jsonl")
    triage, triage_bad = rows(store / "triage.jsonl")
    labels, _ = rows(store / "labels.jsonl")
    decisions, _ = rows(store / "decisions.jsonl")
    actions, _ = rows(store / "manual-actions.jsonl")

    feed_ids = [str(r.get("event_id") or "") for r in feed]
    feed_set = {i for i in feed_ids if i}
    duplicate_feed = [i for i, n in collections.Counter(feed_ids).items() if n > 1 and i]

    triage_ids = [str(r.get("event_id") or "") for r in triage]
    counts = collections.Counter(triage_ids)
    scored_twice = [i for i, n in counts.items() if n > 1 and i]

    return {
        "store": str(store),
        "feed": {
            "records": len(feed),
            "bad_lines": feed_bad,
            "duplicate_event_ids": len(duplicate_feed),
            "duplicate_samples": duplicate_feed[:5],
            "missing_event_id": sum(1 for r in feed if not str(r.get("event_id") or "")),
            "missing_rule_id": sum(1 for r in feed
                                   if not str((r.get("rule") or {}).get("id") or "")),
            "missing_timestamp": sum(1 for r in feed
                                     if not (r.get("timestamp") or r.get("forwarded_at"))),
            "schemas": dict(collections.Counter(str(r.get("schema") or "-") for r in feed)),
        },
        "triage": {
            "records": len(triage),
            "bad_lines": triage_bad,
            "distinct_event_ids": len({i for i in triage_ids if i}),
            "events_scored_more_than_once": len(scored_twice),
            "duplicate_samples": scored_twice[:5],
            "orphans_not_in_feed": len({i for i in triage_ids if i} - feed_set),
            "feed_events_never_scored": len(feed_set - {i for i in triage_ids if i}),
            "verdicts": dict(collections.Counter(str(r.get("verdict") or "-") for r in triage)),
            "engines": dict(collections.Counter(str(r.get("engine") or "-") for r in triage)),
            "without_assessment": sum(1 for r in triage if not r.get("assessment")),
            "with_replacement_chars": sum(1 for r in triage
                                          if "\ufffd" in json.dumps(r, ensure_ascii=False)),
        },
        "analyst": {"labels": len(labels), "decisions": len(decisions),
                    "manual_actions": len(actions)},
        "hard_failures": [],
    }


def verdict(report: dict) -> int:
    feed, triage = report["feed"], report["triage"]
    failures = report["hard_failures"]
    if feed["bad_lines"]:
        failures.append(f"feed has {feed['bad_lines']} unparsable line(s)")
    if feed["duplicate_event_ids"]:
        failures.append(f"feed has {feed['duplicate_event_ids']} duplicate event_id(s)")
    if feed["missing_event_id"]:
        failures.append(f"feed has {feed['missing_event_id']} record(s) without event_id")
    if triage["bad_lines"]:
        failures.append(f"triage store has {triage['bad_lines']} unparsable line(s)")
    return 1 if failures else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AegisSOC store integrity audit")
    parser.add_argument("--store", type=Path, default=DEFAULT_STORE)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    report = audit(args.store)
    code = verdict(report)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return code

    feed, triage = report["feed"], report["triage"]
    print(f"store: {report['store']}")
    print(f"feed   : {feed['records']} records, {feed['bad_lines']} bad lines, "
          f"duplicates={feed['duplicate_event_ids']}, missing event_id={feed['missing_event_id']}, "
          f"missing rule_id={feed['missing_rule_id']}, missing ts={feed['missing_timestamp']}")
    print(f"triage : {triage['records']} records, {triage['distinct_event_ids']} distinct ids, "
          f"scored twice={triage['events_scored_more_than_once']}, "
          f"orphans={triage['orphans_not_in_feed']}, "
          f"never scored={triage['feed_events_never_scored']}")
    print(f"         verdicts={triage['verdicts']}")
    print(f"         engines={triage['engines']}")
    print(f"         no assessment={triage['without_assessment']}, "
          f"replacement chars={triage['with_replacement_chars']}")
    print(f"analyst: {report['analyst']}")
    if report["hard_failures"]:
        print("FAIL: " + "; ".join(report["hard_failures"]))
    else:
        print("PASS: no hard data-integrity failure "
              "(multiple verdicts per event are reported, not fatal, until the single-writer cutover)")
    return code


if __name__ == "__main__":
    sys.exit(main())
