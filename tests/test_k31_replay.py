#!/usr/bin/env python3
"""K31 replay/regression coverage for the producer and the alert follower."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
PRODUCER = ROOT / "integrations" / "custom-aegis.py"
FOLLOWER = ROOT / "tools" / "aegis-follow.py"


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


producer = load(PRODUCER, "k31_custom_aegis")
follower = load(FOLLOWER, "k31_aegis_follow")


def collect(seen: list):
    def run(line):
        seen.append(line)
        return True
    return run


def alert(**changes) -> dict:
    base = {
        "timestamp": "2026-11-22T00:00:00Z",
        "location": "EventChannel",
        "manager": {"name": "wazuh-manager"},
        "agent": {"id": "001", "name": "web01", "ip": "192.0.2.50"},
        "rule": {"id": "100650", "level": 12, "groups": ["firewall"],
                 "mitre": {"id": ["T1046"]}},
        "data": {"srcip": "203.0.113.66", "dstip": "192.0.2.50",
                 "win": {"eventdata": {"stage": "one"}}},
        "full_log": "firewall dropped inbound packet from 203.0.113.66",
    }
    base.update(changes)
    return base


class ProducerDedupTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.ndjson = self.tmp / "forward.jsonl"
        self.db = self.tmp / "state" / "forward-dedup.sqlite3"
        self.env = dict(os.environ)
        self.env.update({
            "AEGIS_ENV_FILE": str(self.tmp / "missing.env"),
            "AEGIS_STATE": str(self.tmp / "state"),
            "AEGIS_NDJSON": str(self.ndjson),
            "AEGIS_FAILED": str(self.tmp / "failed.jsonl"),
            "AEGIS_INTEGRATION_LOG": str(self.tmp / "integration.log"),
            "AEGIS_ASSETS_FILE": str(self.tmp / "assets.json"),
            "AEGIS_RESPONSE_LOG": str(self.tmp / "response.jsonl"),
            "AEGIS_MIN_LEVEL": "7",
            "AEGIS_WEBHOOK_URL": "",
            "AEGIS_WEBHOOK_SECRET": "",
            "ABUSEIPDB_KEY": "",
            "VIRUSTOTAL_KEY": "",
            "OTX_KEY": "",
        })

    def tearDown(self):
        self._tmp.cleanup()

    def run_producer(self, source: dict) -> list[dict]:
        proc = subprocess.run(
            [sys.executable, str(PRODUCER)],
            input=json.dumps({"alert": source}), text=True,
            capture_output=True, env=self.env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [json.loads(line) for line in
                self.ndjson.read_text(encoding="utf-8").splitlines() if line.strip()]

    def test_repeated_source_alert_is_appended_once(self):
        source = alert()
        first = self.run_producer(source)
        second = self.run_producer(source)
        third = self.run_producer(source)
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1, "replay must not append a second row")
        self.assertEqual(len(third), 1)
        self.assertEqual(second, first)
        ids = [row["event_id"] for row in second]
        self.assertEqual(len(ids), len(set(ids)))
        conn = sqlite3.connect(self.db)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forwarded").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM pending").fetchone()[0], 0)
        finally:
            conn.close()

    def test_concurrent_replays_append_once(self):
        payload = json.dumps({"alert": alert()})
        procs = [subprocess.Popen(
            [sys.executable, str(PRODUCER)], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=self.env) for _ in range(2)]
        for proc in procs:
            out, err = proc.communicate(payload, timeout=60)
            self.assertEqual(proc.returncode, 0, err)
        rows = [json.loads(line) for line in
                self.ndjson.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 1)
        log = (self.tmp / "integration.log").read_text(encoding="utf-8")
        self.assertEqual(log.count("duplicate event suppressed"), 1)
        conn = sqlite3.connect(self.db)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forwarded").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM pending").fetchone()[0], 0)
        finally:
            conn.close()

    def test_producer_write_lock_serialises_processes(self):
        probe = self.tmp / "lock_probe.py"
        trace = self.tmp / "lock.trace"
        probe.write_text(
            "import importlib.util, sys, time\n"
            "from pathlib import Path\n"
            f"spec = importlib.util.spec_from_file_location('p', {str(PRODUCER)!r})\n"
            "p = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(p)\n"
            "with open(sys.argv[2], 'a', encoding='utf-8') as out:\n"
            "    with p._write_lock(Path(sys.argv[1])):\n"
            "        out.write(sys.argv[3] + '-start\\n'); out.flush()\n"
            "        time.sleep(0.4)\n"
            "        out.write(sys.argv[3] + '-end\\n'); out.flush()\n",
            encoding="utf-8")
        trace.write_text("", encoding="utf-8")
        first = subprocess.Popen(
            [sys.executable, str(probe), str(self.db), str(trace), "A"])
        for _ in range(100):
            if "A-start" in trace.read_text(encoding="utf-8"):
                break
            time.sleep(0.05)
        second = subprocess.Popen(
            [sys.executable, str(probe), str(self.db), str(trace), "B"])
        try:
            self.assertEqual(first.wait(timeout=10), 0)
            self.assertEqual(second.wait(timeout=10), 0)
            self.assertEqual(trace.read_text(encoding="utf-8").splitlines(),
                             ["A-start", "A-end", "B-start", "B-end"])
        finally:
            for proc in (first, second):
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=10)

    def test_distinct_alert_with_same_event_id_is_preserved(self):
        first_source = alert()
        second_source = alert(data=dict(first_source["data"],
                                        win={"eventdata": {"stage": "two"}}))
        first = self.run_producer(first_source)
        rows = self.run_producer(second_source)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["event_id"], rows[1]["event_id"],
                         "deterministic event-id semantics are unchanged")
        identities = [(row["event_id"], producer.payload_fingerprint(row))
                      for row in rows]
        self.assertEqual(len(identities), len(set(identities)),
                         "post-deploy metric: duplicate identities, not event_ids")
        self.assertEqual(len({row["event_id"] for row in rows}), 1)
        self.assertEqual(rows[0]["schema"], "aegis.alert.v3")
        self.assertEqual(len(rows[0]["event_id"]), 32)

    def test_pending_claim_without_output_is_recovered(self):
        expected = self.run_producer(alert())[0]
        self.ndjson.unlink()
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("DELETE FROM forwarded")
            conn.execute(
                "INSERT INTO pending (event_id, identity, payload) VALUES (?,?,?)",
                (expected["event_id"], producer.payload_fingerprint(expected),
                 json.dumps(expected)))
            conn.commit()
        finally:
            conn.close()
        rows = self.run_producer(alert())
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0], expected, "first claim's payload is replayed, not mutated")
        conn = sqlite3.connect(self.db)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM pending").fetchone()[0], 0)
        finally:
            conn.close()

    def test_pending_claim_with_output_is_not_appended_twice(self):
        expected = self.run_producer(alert())[0]
        conn = sqlite3.connect(self.db)
        try:
            conn.execute("DELETE FROM forwarded")
            conn.execute(
                "INSERT INTO pending (event_id, identity, payload) VALUES (?,?,?)",
                (expected["event_id"], producer.payload_fingerprint(expected),
                 json.dumps(expected)))
            conn.commit()
        finally:
            conn.close()
        rows = self.run_producer(alert())
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0], expected)
        conn = sqlite3.connect(self.db)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM pending").fetchone()[0], 0)
        finally:
            conn.close()

    def test_termination_before_cursor_commit_replays_but_appends_once(self):
        source = alert()
        alerts = self.tmp / "alerts.json"
        state = self.tmp / "follow.offset"
        alerts.write_bytes((json.dumps(source) + "\n").encode("utf-8"))
        state.write_text("0 0\n", encoding="ascii")
        old_alerts, old_state = follower.ALERTS, follower.STATE
        follower.ALERTS, follower.STATE = alerts, state

        def call_producer(line: bytes):
            envelope = json.dumps({"alert": json.loads(line)})
            proc = subprocess.run(
                [sys.executable, str(PRODUCER)], input=envelope,
                text=True, capture_output=True, env=self.env, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)

        completed = []

        def producer_then_die(line):
            call_producer(line)
            completed.append(line)
            raise SystemExit(3)                 # killed before cursor commit

        try:
            with self.assertRaises(SystemExit):
                follower.drain(state, producer_then_die)
            self.assertEqual(int(state.read_text().split()[1]), 0)
            self.assertEqual(len(completed), 1)

            replayed = []

            def producer_ok(line):
                call_producer(line)
                replayed.append(line)
                return True

            self.assertEqual(follower.drain(state, producer_ok), 1)
            self.assertEqual(len(replayed), 1)
        finally:
            follower.ALERTS, follower.STATE = old_alerts, old_state

        rows = [json.loads(line) for line in
                self.ndjson.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 1, "replay must be suppressed by SQLite dedup")
        conn = sqlite3.connect(self.db)
        try:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forwarded").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM pending").fetchone()[0], 0)
        finally:
            conn.close()

    def test_webhook_is_not_sent_for_a_duplicate(self):
        enqueued = {"alert": alert()}
        with mock.patch.object(producer, "STATE_DIR", self.db.parent), \
             mock.patch.object(producer, "DEDUP_FILE", self.db), \
             mock.patch.object(producer, "NDJSON_FILE", self.ndjson), \
             mock.patch.object(producer, "FAILED_FILE", self.tmp / "failed.jsonl"), \
             mock.patch.object(producer, "CACHE_FILE", self.tmp / "cache.json"), \
             mock.patch.object(producer, "LOG_FILE", self.tmp / "integration.log"), \
             mock.patch.object(producer, "CONFIG_FILE", self.tmp / "missing.env"), \
             mock.patch.object(producer, "ASSETS_FILE", self.tmp / "assets.json"), \
             mock.patch.object(producer, "RED_TEAM_FILE", self.tmp / "red-team"), \
             mock.patch.object(producer, "RESPONSE_FILE", self.tmp / "response.jsonl"), \
             mock.patch.object(producer, "load_config", return_value={
                 "AEGIS_WEBHOOK_URL": "http://example.invalid/ingest",
                 "AEGIS_WEBHOOK_SECRET": "not-a-real-secret"}), \
             mock.patch.object(producer, "post_webhook", return_value=True) as posted:
            for _ in range(2):
                with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(enqueued))):
                    self.assertEqual(producer.main(), 0)
            self.assertEqual(posted.call_count, 1)
            body = posted.call_args.args[1]
            self.assertEqual(json.loads(body)["schema"], "aegis.alert.v3")


class FollowerReplayTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.alerts = self.tmp / "alerts.json"
        self.state = self.tmp / "follow.offset"
        self.alerts.write_bytes(b"")
        self.state.write_text("0 0\n", encoding="ascii")
        self._alerts = follower.ALERTS
        self._state = follower.STATE
        follower.ALERTS = self.alerts
        follower.STATE = self.state

    def tearDown(self):
        follower.ALERTS = self._alerts
        follower.STATE = self._state
        self._tmp.cleanup()

    def write(self, *lines: bytes):
        self.alerts.write_bytes(b"".join(lines))

    def test_cursor_persists_after_each_line_and_restart_does_not_replay(self):
        self.write(b'{"rule":{"level":9}}\n', b'{"rule":{"level":9}}\n')
        seen = []
        self.assertEqual(follower.drain(self.state, collect(seen)), 2)
        self.assertEqual(len(seen), 2)
        self.assertEqual(int(self.state.read_text().split()[1]), self.alerts.stat().st_size)
        self.assertEqual(follower.drain(self.state, collect(seen)), 0)
        self.assertEqual(len(seen), 2)

    def test_termination_before_cursor_commit_replays_line(self):
        self.write(b'{"n":1}\n', b'{"n":2}\n', b'{"n":3}\n')
        seen = []

        def producer_then_die(line):
            seen.append(line)                   # producer completed
            if len(seen) == 1:
                raise SystemExit(3)             # killed before cursor commit
            return True

        with self.assertRaises(SystemExit):
            follower.drain(self.state, producer_then_die)
        self.assertEqual(int(self.state.read_text().split()[1]), 0)
        self.assertEqual(len(seen), 1)
        seen.clear()
        self.assertEqual(follower.drain(self.state, collect(seen)), 3)
        self.assertEqual([json.loads(line)["n"] for line in seen], [1, 2, 3])

    def test_producer_failure_is_replayed_not_committed(self):
        self.write(b'{"n":1}\n', b'{"n":2}\n')
        seen = []

        def fail_once(line):
            seen.append(line)
            return len(seen) > 1                # first producer invocation fails

        self.assertEqual(follower.drain(self.state, fail_once), 0)
        self.assertEqual(int(self.state.read_text().split()[1]), 0)
        seen.clear()
        self.assertEqual(follower.drain(self.state, collect(seen)), 2)
        self.assertEqual([json.loads(line)["n"] for line in seen], [1, 2])

    def test_malformed_line_is_skipped_without_subprocess(self):
        with mock.patch.object(follower.subprocess, "run") as run:
            self.assertTrue(follower.forward(b"not-json\n"))
            self.assertTrue(follower.forward(b'[]\n'))
            run.assert_not_called()

    def test_rotation_starts_at_zero_of_the_new_file(self):
        self.write(b'{"n":1}\n')
        follower.drain(self.state, lambda line: True)
        self.alerts.unlink()                 # rotation creates a new inode
        self.write(b'{"n":2}\n')
        seen = []
        follower.drain(self.state, collect(seen))
        self.assertEqual([json.loads(line)["n"] for line in seen], [2])

    def test_truncation_reads_from_start(self):
        self.write(b'{"n":1}\n', b'{"n":2}\n')
        follower.drain(self.state, lambda line: True)
        self.write(b'{"n":3}\n')
        seen = []
        follower.drain(self.state, collect(seen))
        self.assertEqual([json.loads(line)["n"] for line in seen], [3])

    def test_partial_tail_is_retried_when_completed(self):
        self.write(b'{"n":1}\n', b'{"n":2')
        seen = []
        follower.drain(self.state, collect(seen))
        self.assertEqual(len(seen), 1)
        self.assertEqual(int(self.state.read_text().split()[1]), len(b'{"n":1}\n'))
        self.alerts.write_bytes(self.alerts.read_bytes() + b'}\n')
        follower.drain(self.state, collect(seen))
        self.assertEqual(len(seen), 2)
        self.assertEqual(json.loads(seen[1])["n"], 2)

    def test_only_one_follower_instance_can_hold_the_lock(self):
        with follower.instance_lock(self.state):
            with self.assertRaises(OSError):
                with follower.instance_lock(self.state):
                    pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
