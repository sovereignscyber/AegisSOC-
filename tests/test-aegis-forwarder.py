#!/usr/bin/env python3
"""
Offline functional test for integrations/custom-aegis.py.

Runs the forwarder exactly the way Wazuh does (JSON on stdin) with a
temporary state directory, then checks the v3 payload contract that the
AI layer depends on:

  * asset labelling (AD / web / red team)
  * ATT&CK technique ids + derived tactics
  * detection latency
  * correlation keys / incident key
  * response evidence + time-to-contain

usage:  python3 tests/test-aegis-forwarder.py
No network, no API keys, no Wazuh installation required.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "integrations" / "custom-aegis.py"


def load_module():
    spec = importlib.util.spec_from_file_location("custom_aegis", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def main() -> int:
    module = load_module()
    failures: list[str] = []

    def check(condition: bool, label: str) -> None:
        if condition:
            print(f"  ok   {label}")
        else:
            print(f"  FAIL {label}")
            failures.append(label)

    with tempfile.TemporaryDirectory(prefix="aegis-test-") as tmp:
        tmp_path = Path(tmp)
        assets_file = tmp_path / "assets.json"
        assets_file.write_text(json.dumps({
            "generated_at": iso(datetime.now(timezone.utc)),
            "assets": {
                "192.0.2.100": {"role": "wazuh-manager",
                                  "criticality": 10},
                "192.0.2.200": {"role": "domain-controller",
                                  "criticality": 10},
                "192.0.2.50": {"role": "web-server", "criticality": 8},
            },
            "red_team": ["192.0.2.70"],
        }), encoding="utf-8")

        ndjson = tmp_path / "forward.jsonl"
        responses = tmp_path / "response.jsonl"
        env = dict(os.environ)
        env.update({
            "AEGIS_ENV_FILE": str(tmp_path / "missing.env"),
            "AEGIS_STATE": str(tmp_path / "state"),
            "AEGIS_NDJSON": str(ndjson),
            "AEGIS_FAILED": str(tmp_path / "failed.jsonl"),
            "AEGIS_INTEGRATION_LOG": str(tmp_path / "integration.log"),
            "AEGIS_ASSETS_FILE": str(assets_file),
            "AEGIS_RESPONSE_LOG": str(responses),
            "AEGIS_MIN_LEVEL": "7",
        })

        alert_ts = datetime.now(timezone.utc) - timedelta(seconds=2)
        alert = {
            "timestamp": iso(alert_ts),
            "location": "EventChannel",
            "manager": {"name": "wazuh-manager"},
            "agent": {"id": "002", "name": "ad-dc-01", "ip": "192.0.2.200"},
            "rule": {
                "id": "101612",
                "level": 15,
                "description": "AD ATTACK TOOL executed on ad-dc-01",
                "groups": ["windows", "asset_defense", "attack_indicator"],
                "mitre": {"id": ["T1003", "T1558"]},
            },
            "data": {
                "srcip": "192.0.2.70",
                "dstip": "192.0.2.200",
                "win": {
                    "system": {"eventID": "1"},
                    "eventdata": {
                        "image": r"C:\Windows\Temp\mimikatz.exe",
                        "subjectUserName": "EXAMPLE\\redteam-user",
                    },
                },
            },
            "full_log": "Sysmon process create mimikatz.exe",
        }
        envelope = {"version": 1, "integration": "custom-aegis",
                    "parameters": {}, "alert": alert}

        def run() -> dict:
            proc = subprocess.run(
                [sys.executable, str(SCRIPT)],
                input=json.dumps(envelope), text=True,
                capture_output=True, env=env, timeout=60)
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr or proc.stdout)
            lines = ndjson.read_text(encoding="utf-8").splitlines()
            if not lines:
                raise RuntimeError("forwarder wrote no NDJSON")
            return json.loads(lines[-1])

        print("[1] alert payload")
        payload = run()
        check(payload["schema"] == "aegis.alert.v3", "schema is aegis.alert.v3")
        check(payload["severity"]["label"] == "emergency",
              "severity label = emergency")
        check(payload["asset"]["role"] == "domain-controller",
              "target asset = domain-controller")
        check(payload["asset"]["criticality"] == 10,
              "asset criticality = 10")
        check(payload["red_team"]["is_red_team"] is True,
              "red-team flag set for 192.0.2.70")
        check(payload["mitre"]["technique_ids"] == ["T1003", "T1558"],
              "technique ids preserved")
        check("credential-access" in payload["mitre"]["tactics"],
              "technique -> tactic mapping")
        check(payload["mitre"]["kill_chain_stage"] == "credential-access",
              "kill-chain stage")
        check("src:192.0.2.70" in payload["correlation"]["keys"],
              "correlation key for source")
        check(payload["timestamps"]["detection_latency_seconds"] is not None,
              "detection latency present")
        check(len(payload["event_id"]) == 32, "event id is a 32-char hash")
        check(len(payload["incident_key"]) == 16,
              "incident key matches AR format")

        print("[2] response evidence (MTTC)")
        response_ts = alert_ts + timedelta(seconds=12)
        responses.write_text(json.dumps({
            "schema": "aegis.response.v1",
            "ts": iso(response_ts),
            "action": "block_ip",
            "status": "success",
            "ip": "192.0.2.70",
            "timeout_seconds": 3600,
            "incident_key": payload["incident_key"],
            "tool": "wazuh-block-ip",
        }) + "\n", encoding="utf-8")

        # K31: a replay is suppressed, so vary a non-identity field to keep
        # the same event_id/incident_key while producing a distinct alert.
        alert["data"]["win"]["eventdata"]["stage"] = "two"
        payload2 = run()
        check(payload2["response"]["has_actions"] is True,
              "response actions joined to the alert")
        check(payload2["response"]["time_to_contain_seconds"] == 12.0,
              "time-to-contain = 12 seconds")
        check(payload2["response"]["actions"][0]["delay_seconds"] == 12.0,
              "per-action delay present")

        print("[3] helper edge cases")
        check(module.severity_label(0) == "info", "level 0 -> info")
        check(module.severity_label(5) == "medium", "level 5 -> medium")
        check(module.severity_label(9) == "high", "level 9 -> high")
        check(module.tactics_for(["T1003.006"]) == ["credential-access"],
              "sub-technique inherits parent tactic")
        check(module.ip_in_any("192.0.2.70", ["192.0.2.0/24"]) is True,
              "CIDR red-team matching")
        check(module.parse_time("2026-01-02T03:04:05+0000") is not None,
              "Wazuh +0000 timestamp parses")
        check(module.parse_time("not-a-time") is None,
              "invalid timestamp rejected")

    print()
    if failures:
        print(f"FAILED: {len(failures)} check(s)")
        return 1
    print("all forwarder checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
