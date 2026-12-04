"""Runtime source integrity for Dashboard V2.

A CPython process has no immutable application image to hash, so V2 does the
one thing that *is* verifiable: it hashes the source modules it loaded at
process start and compares those bytes with the same files on disk at every
health check, and with an expected release manifest when one is present.

This deliberately does NOT claim that any other process (including PID 4732
on :8099) matches its on-disk source. That cannot be proven from here.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Every V2 module plus every existing engine module this process executes.
SOURCE_FILES = (
    "dashboard_v2/__init__.py",
    "dashboard_v2/__main__.py",
    "dashboard_v2/ai_worker.py",
    "dashboard_v2/app.py",
    "dashboard_v2/correlation_timeline.py",
    "dashboard_v2/data.py",
    "dashboard_v2/integrity.py",
    "dashboard_v2/l2_investigation.py",
    "dashboard_v2/service.py",
    "dashboard_v2/synthetic_provenance.py",
    "dashboard_v2/ui.py",
    "engines/aegis_fwctl.py",
    "engines/ai_contract.py",
    "engines/ai_provider.py",
    "engines/event_schema.py",
    "engines/incident_analysis.py",
    "engines/soc_chatbot.py",
    "engines/soc_integration.py",
    "engines/soar.py",
    "engines/wazuh_api.py",
    "engines/virustotal.py",
)

MANIFEST_PATH = Path(__file__).resolve().parent / "release-manifest.json"


def _sha256(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def snapshot(root: Path = ROOT) -> dict[str, str]:
    """Hash all V2 source files as they exist now."""
    return {rel: digest for rel in SOURCE_FILES
            if (digest := _sha256(root / rel)) is not None}


class RuntimeIntegrity:
    """Captures a startup snapshot and verifies it against disk and release."""

    def __init__(self, root: Path = ROOT, manifest_path: Path = MANIFEST_PATH):
        self.root = Path(root)
        self.manifest_path = Path(manifest_path)
        self.started_at = _now()
        self.loaded = snapshot(self.root)
        self.fingerprint = self._fingerprint(self.loaded)
        self.expected = self._load_manifest()

    @staticmethod
    def _fingerprint(files: dict[str, str]) -> str:
        raw = json.dumps(files, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _load_manifest(self) -> dict | None:
        try:
            data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) and isinstance(data.get("files"), dict) else None

    def write_manifest(self) -> dict:
        """Freeze the current source bytes as the expected deployment artifact."""
        current = snapshot(self.root)
        payload = {
            "version": 1, "created_at": _now(),
            "fingerprint": self._fingerprint(current), "files": current,
            "note": "Source fingerprint only; not a compiled image or process image.",
        }
        self.manifest_path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        self.expected = payload
        return payload

    def verify(self) -> dict:
        current = snapshot(self.root)
        mismatches = [
            {"file": rel, "startup": self.loaded.get(rel), "disk": current.get(rel)}
            for rel in sorted(set(self.loaded) | set(current))
            if self.loaded.get(rel) != current.get(rel)
        ]
        missing = [rel for rel in SOURCE_FILES if rel not in current]
        expected_ok = None
        if self.expected:
            expected_ok = (self.expected.get("fingerprint") == self._fingerprint(current)
                           and self.expected.get("files") == current)
        return {
            "verified": not mismatches and not missing,
            "fingerprint": self.fingerprint,
            "disk_fingerprint": self._fingerprint(current),
            "matches_release_manifest": expected_ok,
            "release_manifest_present": self.expected is not None,
            "files_hashed": len(self.loaded),
            "started_at": self.started_at,
            "checked_at": _now(),
            "mismatches": mismatches,
            "missing": missing,
            "scope": "V2 source modules loaded by this process",
            "limitations": [
                "Python has no immutable process image; this compares loaded-time and "
                "current on-disk source bytes, not a signed binary.",
                "This cannot verify PID 4732 or the frozen :8099 dashboard.",
                "A privileged local user can alter both source and manifest.",
            ],
        }
