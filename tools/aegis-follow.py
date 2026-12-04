#!/usr/bin/env python3
"""aegis-follow - drive the AEGIS alert export from alerts.json.

Wazuh's integratord never receives alerts on this build (analysisd does not
enqueue them), so a <integration> block is inert here.  This small daemon
tails alerts.json and pipes each alert into the custom-aegis script, which
builds the aegis.alert.v3 record.  One subprocess per alert; the script
exits immediately for alerts below AEGIS_MIN_LEVEL and does no network I/O
unless the enrichment API keys are configured.

State lives in AEGIS_FOLLOW_STATE as "<inode> <offset>". It is committed only
after the producer succeeds, so a crash replays the line; producer dedup makes
that safe. A non-blocking instance lock prevents two followers reading the same
offset. A fresh install starts at the current end.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
try:
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None

ALERTS = Path(os.environ.get("AEGIS_ALERTS",
                             "/var/ossec/logs/alerts/alerts.json"))
STATE = Path(os.environ.get("AEGIS_FOLLOW_STATE",
                            "/var/lib/aegis/follow.offset"))
SCRIPT = os.environ.get("AEGIS_INTEGRATION",
                        "/var/ossec/integrations/custom-aegis")
POLL = float(os.environ.get("AEGIS_FOLLOW_POLL", "5"))


@contextlib.contextmanager
def instance_lock(state: Path):
    """Fail fast instead of letting two followers consume the same cursor."""
    lock = state.with_name(state.name + ".lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    with lock.open("a+") as fh:
        if msvcrt is not None and not lock.stat().st_size:
            fh.write("x")
            fh.flush()
        if fcntl is not None:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        elif msvcrt is not None:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(fh, fcntl.LOCK_UN)
            elif msvcrt is not None:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)


def read_state(state: Path) -> tuple[int, int]:
    try:
        inode, offset = state.read_text(encoding="ascii").split()
        return int(inode), int(offset)
    except (OSError, ValueError):
        st = ALERTS.stat()
        return st.st_ino, st.st_size


def write_state(state: Path, inode: int, offset: int) -> None:
    state.parent.mkdir(parents=True, exist_ok=True)
    tmp = state.with_name(state.name + ".tmp")
    with tmp.open("w", encoding="ascii") as fh:
        fh.write(f"{inode} {offset}\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, state)
    try:  # make the rename durable on POSIX; Windows has no directory fsync
        dfd = os.open(state.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def ensure_state(state: Path) -> None:
    """A first run starts at the end - the log already holds days of history."""
    if not state.exists():
        st = ALERTS.stat()
        write_state(state, st.st_ino, st.st_size)


def drain(state: Path, run) -> int:
    """Forward lines at least once; commit the cursor only after success."""
    st = ALERTS.stat()
    saved_inode, saved_offset = read_state(state)
    inode, offset = saved_inode, saved_offset
    if inode != st.st_ino or st.st_size < offset:
        inode, offset = st.st_ino, 0           # rotated or truncated
        write_state(state, inode, offset)
    sent = 0
    with open(ALERTS, "rb") as fh:
        fh.seek(offset)
        while True:
            line = fh.readline()
            if not line.endswith(b"\n"):
                break                          # half-written alert, retry later
            offset += len(line)
            if not run(line):
                break                          # replay this line on next drain
            write_state(state, inode, offset)  # commit after producer success
            sent += 1
    return sent


def forward(line: bytes) -> bool:
    try:
        alert = json.loads(line)
    except ValueError:
        return True                            # nothing to forward; skip it
    if not isinstance(alert, dict):
        return True                            # nothing to forward; skip it
    envelope = json.dumps({"alert": alert}, ensure_ascii=False).encode("utf-8")
    try:
        proc = subprocess.run([SCRIPT], input=envelope, timeout=120,
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def selftest() -> int:
    global ALERTS, STATE
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        ALERTS = Path(tmp) / "alerts.json"
        STATE = Path(tmp) / "follow.offset"
        ALERTS.write_bytes(b'{"rule":{"level":9}}\n{"rule":{"level":9}}\n{"rule"')
        STATE.write_text(f"{ALERTS.stat().st_ino} 0\n", encoding="ascii")
        seen: list[bytes] = []
        assert drain(STATE, lambda l: bool(seen.append(l)) or True) == 2
        assert STATE.read_text().split()[1] == "42", STATE.read_text()
        ALERTS.write_bytes(b'{"rule":{"level":9}}\n')      # truncated/rotated
        assert drain(STATE, lambda l: bool(seen.append(l)) or True) == 1
        assert drain(STATE, lambda l: bool(seen.append(l)) or True) == 0
        assert len(seen) == 3, len(seen)
        STATE.unlink()                                     # fresh install
        ensure_state(STATE)
        assert STATE.read_text().split()[1] == str(ALERTS.stat().st_size)
        ALERTS.write_bytes(ALERTS.read_bytes() + b'{"rule":{"level":9}}\n')
        assert drain(STATE, lambda l: bool(seen.append(l)) or True) == 1
        assert len(seen) == 4, len(seen)
    print("aegis-follow selftest: OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true",
                        help="single pass instead of looping")
    parser.add_argument("--selftest", action="store_true",
                        help="run the built-in checks and exit")
    args = parser.parse_args()
    if args.selftest:
        return selftest()
    try:
        with instance_lock(STATE):
            while True:
                try:
                    ensure_state(STATE)
                    drain(STATE, forward)
                except OSError as exc:
                    # alerts.json disappears briefly while the manager restarts.
                    print(f"aegis-follow: {exc}", file=sys.stderr, flush=True)
                if args.once:
                    return 0
                time.sleep(POLL)
    except OSError:
        print("aegis-follow: another instance is already running", file=sys.stderr,
              flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
