"""Bounded SOAR executor adapter for the local Aegis firewall control socket.

This module never opens a shell and never contacts the unverified :8099 path.
It sends structured JSON to an authorized local daemon over AF_UNIX and always
reads back state before claiming success. With no socket deployed it fails
closed: the SOAR core records ``failed`` and the audit chain stays intact.

The daemon itself is out of scope here; this is only its client. A caller must
independently enforce the same target/TTL policy on the daemon side.
"""
from __future__ import annotations

import ipaddress
import json
import os
import socket
from pathlib import Path

import soar
import soc_integration as si

SOCKET_PATH = os.environ.get("AEGIS_FWCTL_SOCKET", "/run/aegis/fwctl.sock")
TIMEOUT_S = 5.0
MAX_MSG = 65536
TTL_MIN, TTL_MAX, DEFAULT_TTL = 60, 86400, 3600
ALLOWED_ACTIONS = frozenset({"block_ip_host"})


def adapter_state() -> dict:
    """Presence only — no socket data, key or path contents are exposed as secrets."""
    return {"socket_configured": bool(SOCKET_PATH),
            "socket_present": Path(SOCKET_PATH).exists() if SOCKET_PATH else False,
            "allowed_actions": sorted(ALLOWED_ACTIONS),
            "ttl_bounds_s": [TTL_MIN, TTL_MAX]}


def _socket_transport(payload: dict, path: str | None = None) -> dict:
    target = path or SOCKET_PATH
    if not target or not Path(target).exists():
        raise RuntimeError("fwctl socket unavailable")
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(TIMEOUT_S)
    try:
        conn.connect(target)
        conn.sendall((json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8"))
        buf = b""
        while not buf.endswith(b"\n") and len(buf) < MAX_MSG:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
    finally:
        conn.close()
    if not buf.endswith(b"\n"):
        raise RuntimeError("fwctl response incomplete")
    reply = json.loads(buf[:MAX_MSG].decode("utf-8"))
    if not isinstance(reply, dict):
        raise RuntimeError("fwctl response malformed")
    return reply


def _apply_payload(row: dict) -> tuple[dict | None, str]:
    if row.get("action") not in ALLOWED_ACTIONS:
        return None, f"action {row.get('action')!r} has no executor adapter"
    target = str(row.get("target") or "").strip()
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return None, "target must be a literal IP address or CIDR"
    if any(net.overlaps(p) for p in soar.protected_networks()):
        return None, "target overlaps a protected network"
    try:
        ttl = int(json.loads(row.get("params") or "{}").get("ttl_s", DEFAULT_TTL))
    except (TypeError, ValueError, json.JSONDecodeError):
        return None, "ttl_s must be an integer"
    if not TTL_MIN <= ttl <= TTL_MAX:
        return None, f"ttl_s must be between {TTL_MIN} and {TTL_MAX}"
    return {"op": "apply", "id": row["action_id"], "src": target, "ttl_s": ttl,
            "owner": str(row.get("proposed_by") or ""),
            "case_id": str(row.get("incident_id") or "")}, ""


def apply(row: dict, *, transport=None) -> dict:
    """Validate and request an enforcement; return the daemon's handle as detail."""
    try:
        payload, err = _apply_payload(row)
        if err:
            return {"ok": False, "detail": err}
        reply = (transport or _socket_transport)(payload)
        if not reply.get("ok"):
            return {"ok": False, "detail": f"fwctl refused: {str(reply.get('error'))[:120]}"}
        return {"ok": True, "detail": json.dumps(reply, separators=(",", ":"))[:400]}
    except Exception as exc:
        return {"ok": False, "detail": f"fwctl {type(exc).__name__}: {str(exc)[:120]}"}


def verify(row: dict, *, transport=None) -> tuple[bool, str]:
    """Read back the rule by action id; absence or mismatch is never success."""
    try:
        reply = (transport or _socket_transport)({"op": "verify", "id": row["action_id"]})
        present = bool(reply.get("present"))
        echoed = str(reply.get("src") or "").strip()
        if present and echoed and echoed != str(row.get("target") or "").strip():
            return False, "fwctl readback target mismatch"
        return present, f"fwctl readback present={str(present).lower()}"
    except Exception as exc:
        return False, f"fwctl verify {type(exc).__name__}: {str(exc)[:120]}"


def rollback(row: dict, *, transport=None) -> bool:
    """Delete the rule, then confirm absence with a fresh read-back."""
    try:
        reply = (transport or _socket_transport)({"op": "delete", "id": row["action_id"]})
        if not reply.get("ok"):
            return False
        present, _ = verify(row, transport=transport)
        return not present
    except Exception:
        return False


def run_action(store, action_id: str, *, actor: dict, dry_run: bool = True,
               transport=None) -> dict:
    """Single-writer orchestration: RBAC, separation of duties, then execute.

    ``dry_run`` is the default. No external effect is requested until the caller
    explicitly opts in and a distinct admin approver is bound to the action.
    """
    si.UserStore.require(actor, "soar_execute")
    row = store.get(action_id)
    appr = store.db.execute("SELECT approver FROM approvals WHERE action_id=?",
                            (action_id,)).fetchone()
    if appr is None:
        raise si.AuthorizationError("action has no approval record")
    requester = str(row.get("proposed_by") or "").strip().lower()
    approver = str(appr["approver"] or "").strip().lower()
    if not requester or requester == approver:
        raise si.AuthorizationError("requester and approver must be different identities")
    who = str(actor.get("username") or "engine")
    if dry_run:
        result = store.execute(action_id, dry_run=True, actor=who)
    else:
        result = store.execute(
            action_id, dry_run=False, actor=who,
            executor=lambda r: apply(r, transport=transport),
            verifier=lambda r: verify(r, transport=transport),
            rollback=lambda r: rollback(r, transport=transport))
    reconciled = store.reconcile(actor=who,
                                 verifier=lambda r: verify(r, transport=transport),
                                 rollback=lambda r: rollback(r, transport=transport))
    return {"action_id": action_id, "dry_run": bool(dry_run), "result": result,
            "reconciled": reconciled, "adapter": adapter_state(),
            "actor": who, "requester": requester, "approver": approver}
