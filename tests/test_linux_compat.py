#!/usr/bin/env python3
"""Platform compatibility: paths, encoding, WAL, crash recovery, atomic append.

Everything here runs on Windows and on Linux. The POSIX permission check is
skipped on Windows because chmod does not model NTFS ACLs.
"""
from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGINES = ROOT / "engines"
sys.path.insert(0, str(ENGINES))

import soar  # noqa: E402

PROBE = """
import os
import sys

sys.path.insert(0, sys.argv[2])
import soar

store = soar.Store(sys.argv[1], hmac_key="probe-key")
mode = sys.argv[3]
if mode == "crash":
    store.request_action(
        incident_id="inc-crash", action="notify_analyst", target="192.0.2.10",
        evidence_ids=["evt-crash"], proposed_by="probe", now=1800000000.0)
    os._exit(0)  # no close, no WAL checkpoint, no audit flush beyond fsync
elif mode == "append":
    for index in range(25):
        store._append_audit({"schema": "aegis.soar.v1", "event": "probe",
                             "actor": sys.argv[4], "n": index})
    store.close()
else:
    raise SystemExit("unknown mode")
"""


def run_probe(script: Path, db: Path, mode: str, actor: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), str(db), str(ENGINES), mode, actor],
        capture_output=True, text=True, timeout=120)


class TestPlatformCompat(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="aegis søar ")
        self.dir = Path(self.tmp.name) / "store with spaces"
        self.db = self.dir / "soar.db"
        self.addCleanup(self.tmp.cleanup)

    def test_wal_is_enabled_on_this_platform(self):
        store = soar.Store(self.db, hmac_key="k")
        self.addCleanup(store.close)
        mode = store.db.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(str(mode).lower(), "wal")

    def test_unicode_paths_and_values_round_trip(self):
        store = soar.Store(self.db, hmac_key="k")
        self.addCleanup(store.close)
        row = store.request_action(
            incident_id="inc-üñî-1", action="notify_analyst",
            target="hôte.example", evidence_ids=["evt-üñî"],
            proposed_by="analyst-ø", now=1_800_000_000.0)
        store.approve(row["action_id"], approver="owner", now=1_800_000_000.0)
        store.execute(row["action_id"], dry_run=True, now=1_800_000_000.0)
        self.assertEqual(store.get(row["action_id"])["incident_id"], "inc-üñî-1")
        line = store.audit_lines()[-1]
        self.assertEqual(line["incident_ref"], "inc-üñî-1")
        self.assertEqual(line["proposed_action"]["target"], "hôte.example")
        self.assertTrue(store.verify_audit()["ok"])

    def test_reopen_after_close_keeps_wal_and_chain(self):
        store = soar.Store(self.db, hmac_key="k")
        store.request_action(incident_id="inc-1", action="notify_analyst",
                             target="192.0.2.10", evidence_ids=["evt-1"],
                             now=1_800_000_000.0)
        store.close()
        again = soar.Store(self.db, hmac_key="k")
        self.addCleanup(again.close)
        self.assertEqual(
            str(again.db.execute("PRAGMA journal_mode").fetchone()[0]).lower(), "wal")
        self.assertTrue(again.verify_audit()["ok"])
        self.assertEqual(again.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_abrupt_process_exit_leaves_a_recoverable_database(self):
        script = self.dir.parent / "probe.py"
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text(PROBE, encoding="utf-8")
        crashed = run_probe(script, self.db, "crash")
        self.assertEqual(crashed.returncode, 0, crashed.stderr)
        store = soar.Store(self.db, hmac_key="probe-key")
        self.addCleanup(store.close)
        self.assertEqual(store.db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        rows = store.db.execute(
            "SELECT * FROM actions WHERE incident_id='inc-crash'").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["state"], "pending_approval")
        self.assertTrue(store.verify_audit()["ok"])

    def test_two_processes_append_without_losing_a_line(self):
        script = self.dir.parent / "probe.py"
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text(PROBE, encoding="utf-8")
        seed = soar.Store(self.db, hmac_key="k")
        seed.close()
        procs = [subprocess.Popen(
            [sys.executable, str(script), str(self.db), str(ENGINES), "append", name],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for name in ("p1", "p2")]
        for proc in procs:
            out, err = proc.communicate(timeout=180)
            self.assertEqual(proc.returncode, 0, err)
        store = soar.Store(self.db, hmac_key="k")
        self.addCleanup(store.close)
        probes = [line for line in store.audit_lines() if line.get("event") == "probe"]
        self.assertEqual(len(probes), 50, "the audit lock lost an append")
        self.assertEqual(len({(line["actor"], line["n"]) for line in probes}), 50)
        self.assertTrue(store.verify_audit()["ok"])

    @unittest.skipUnless(os.name == "posix", "chmod 0600 is POSIX-only")
    def test_store_files_are_owner_only(self):
        store = soar.Store(self.db, hmac_key="k")
        self.addCleanup(store.close)
        store.request_action(incident_id="inc-1", action="notify_analyst",
                             target="192.0.2.10", evidence_ids=["evt-1"],
                             now=1_800_000_000.0)
        for path in (self.db, store.audit_path):
            self.assertTrue(path.exists(), path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600, str(path))

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_sqlite_sidecars_if_present_are_not_world_writable(self):
        store = soar.Store(self.db, hmac_key="k")
        self.addCleanup(store.close)
        store.request_action(incident_id="inc-1", action="notify_analyst",
                             target="192.0.2.10", evidence_ids=["evt-1"],
                             now=1_800_000_000.0)
        for suffix in ("-wal", "-shm"):
            path = Path(str(self.db) + suffix)
            if path.exists():
                self.assertEqual(path.stat().st_mode & 0o777 & 0o002, 0)


class TestSQLiteContract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "soar.db"
        self.addCleanup(self.tmp.cleanup)

    def test_busy_timeout_is_set(self):
        store = soar.Store(self.path, hmac_key="k")
        self.addCleanup(store.close)
        timeout = store.db.execute("PRAGMA busy_timeout").fetchone()[0]
        self.assertGreaterEqual(int(timeout), 5000)

    def test_reopening_does_not_change_the_chain_head(self):
        store = soar.Store(self.path, hmac_key="k")
        store.request_action(incident_id="inc-1", action="notify_analyst",
                             target="192.0.2.10", evidence_ids=["evt-1"],
                             now=1_800_000_000.0)
        head = store.verify_audit()["head"]
        store.close()
        again = soar.Store(self.path, hmac_key="k")
        self.addCleanup(again.close)
        self.assertEqual(again.verify_audit()["head"], head)

    def test_corrupt_audit_line_is_reported_not_repaired(self):
        store = soar.Store(self.path, hmac_key="k")
        store.request_action(incident_id="inc-1", action="notify_analyst",
                             target="192.0.2.10", evidence_ids=["evt-1"],
                             now=1_800_000_000.0)
        store.close()
        blob = store.audit_path.read_text(encoding="utf-8")
        store.audit_path.write_text(blob.replace("notify_analyst", "isolate_host"),
                                    encoding="utf-8")
        again = soar.Store(self.path, hmac_key="k")
        self.addCleanup(again.close)
        result = again.verify_audit()
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "line_hash mismatch")
        row = again.db.execute("SELECT * FROM actions LIMIT 1").fetchone()
        self.assertEqual(row["action"], "notify_analyst")


if __name__ == "__main__":
    unittest.main(verbosity=2)
