#!/usr/bin/env python3
"""Minimal read-only Wazuh API client for AegisSOC.

Credentials come from AEGIS_WAZUH_API_USER / AEGIS_WAZUH_API_PASSWORD; the CA
bundle comes from AEGIS_WAZUH_CA_BUNDLE.  AEGIS_WAZUH_TLS_SERVERNAME may pin the
certificate name when the API is reached by IP.  No credential or token is
logged and nothing is written to disk.
"""
from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import ssl
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any


class WazuhError(RuntimeError):
    """Authentication, transport or API error with a redacted message."""


class _NamedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to an IP while presenting a pinned name for SNI and verification."""

    def __init__(self, host: str, port: int, *, servername: str, context: ssl.SSLContext,
                 timeout: float):
        super().__init__(host, port, context=context, timeout=timeout)
        self._pinned_name = servername

    def connect(self):
        self.sock = self._context.wrap_socket(
            socket.create_connection((self.host, self.port), self.timeout,
                                     self.source_address),
            server_hostname=self._pinned_name)


class WazuhClient:
    def __init__(self, url: str, user: str, password: str, *, timeout_s: float = 10):
        parts = urllib.parse.urlsplit(url or "https://127.0.0.1:55000")
        if parts.scheme != "https" or not parts.hostname:
            raise WazuhError("Wazuh API URL must use https://")
        self.url = url.rstrip("/")
        self.user = user
        self._password = password
        self.timeout_s = timeout_s
        self._host = parts.hostname
        self._port = parts.port or 443
        self._base = parts.path.rstrip("/")
        self._servername = os.environ.get("AEGIS_WAZUH_TLS_SERVERNAME", "").strip() or self._host
        self._ctx = ssl.create_default_context()
        ca_bundle = os.environ.get("AEGIS_WAZUH_CA_BUNDLE", "").strip()
        if ca_bundle:
            if not Path(ca_bundle).is_file():
                raise WazuhError("AEGIS_WAZUH_CA_BUNDLE does not point to a file")
            self._ctx.load_verify_locations(cafile=ca_bundle)
        if self._servername != self._host:
            # Chain is still verified against the CA; the name is checked below.
            self._ctx.check_hostname = False

    @classmethod
    def from_env(cls) -> "WazuhClient":
        return cls(os.environ.get("AEGIS_WAZUH_API_URL", "https://127.0.0.1:55000"),
                   os.environ.get("AEGIS_WAZUH_API_USER", ""),
                   os.environ.get("AEGIS_WAZUH_API_PASSWORD", ""))

    def configured(self) -> bool:
        return bool(self.user and self._password)

    def _check_name(self, cert: dict) -> None:
        names = cert.get("subjectAltName", ())
        dns = {value for kind, value in names if kind == "DNS"}
        if self._servername not in dns:
            raise WazuhError("certificate name does not match AEGIS_WAZUH_TLS_SERVERNAME")

    def _call(self, method: str, path: str, headers: dict[str, str],
              body: bytes = b"", limit: int = 1_000_000) -> dict:
        if not path.startswith("/") or ".." in path:
            raise WazuhError("invalid API path")
        conn = _NamedHTTPSConnection(self._host, self._port, servername=self._servername,
                                     context=self._ctx, timeout=self.timeout_s)
        try:
            conn.request(method, self._base + path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(limit)
            if self._servername != self._host:
                self._check_name(conn.sock.getpeercert())
            if resp.status >= 400:
                raise WazuhError(f"request failed: HTTP {resp.status}")
            result = json.loads(raw.decode("utf-8", "replace"))
        except WazuhError:
            raise
        except (OSError, ssl.SSLError, ValueError, http.client.HTTPException) as exc:
            raise WazuhError(f"transport failed: {type(exc).__name__}") from None
        finally:
            conn.close()
        if not isinstance(result, dict):
            raise WazuhError("unexpected API response")
        return result

    def authenticate(self) -> str:
        if not self.configured():
            raise WazuhError("Wazuh API credentials are not configured")
        token = base64.b64encode(f"{self.user}:{self._password}".encode()).decode()
        body = self._call("POST", "/security/user/authenticate",
                          {"Authorization": "Basic " + token})
        value = (body.get("data") or {}).get("token")
        if not value:
            raise WazuhError("authentication succeeded without a token")
        return str(value)

    def get(self, path: str, token: str, params: dict[str, Any] | None = None) -> dict:
        query = urllib.parse.urlencode(params or {})
        return self._call("GET", path + ("?" + query if query else ""),
                          {"Authorization": "Bearer " + token}, limit=5_000_000)

    def status(self, *, include_alerts: bool = False) -> dict:
        base = {"configured": False, "authenticated": False, "connected": False,
                "live_data": False, "source": "unavailable", "url": self.url}
        if not self.configured():
            return dict(base, note="AEGIS_WAZUH_API_USER / AEGIS_WAZUH_API_PASSWORD not set")
        try:
            token = self.authenticate()
        except WazuhError as exc:
            return dict(base, configured=True, note=f"authentication failed: {exc}"[:200])
        base.update(configured=True, authenticated=True, connected=True,
                    source="wazuh-api", live_data=True)
        try:
            manager_body = self.get("/manager/status", token)
            manager_items = (manager_body.get("data") or {}).get("affected_items", [])
            daemons = {}
            for item in manager_items if isinstance(manager_items, list) else []:
                if not isinstance(item, dict):
                    continue
                name = item.get("daemon")
                if name is not None:
                    daemons[str(name)] = str(item.get("status", "unknown"))
                else:
                    daemons.update({str(k): str(v) for k, v in item.items()})
            manager = {"available": True, "daemons": daemons}
        except WazuhError as exc:
            manager = {"available": False, "note": str(exc)[:200]}
        base["manager"] = manager
        try:
            agents_body = self.get("/agents", token, {"limit": 100})
            data = agents_body.get("data") if isinstance(agents_body, dict) else None
            items = data.get("affected_items", []) if isinstance(data, dict) else []
            inventory = []
            for item in items if isinstance(items, list) else []:
                if not isinstance(item, dict):
                    continue
                inventory.append({
                    "id": str(item.get("id", "")), "name": str(item.get("name", "")),
                    "status": str(item.get("status", "unknown")), "ip": item.get("ip"),
                    "os": item.get("os"), "version": item.get("version"),
                    "manager": item.get("manager"),
                })
            online = sum(1 for item in inventory if item["status"] == "active")
            total = next((data[key] for key in ("totalAffectedItems", "total_affected_items", "total")
                          if isinstance(data, dict) and data.get(key) is not None), len(inventory))
            base.update(agents_available=True, agents_total=total, agents_online=online,
                        agents_offline=len(inventory) - online,
                        agents_inventory=inventory[:100], agents_truncated=len(inventory) >= 100)
        except WazuhError as exc:
            note = str(exc)[:200]
            base.update(agents_available=False, agents_total=None, agents_online=None,
                        agents_offline=None, agents_inventory=[], agents_truncated=False,
                        agents_note=note)
        if include_alerts:
            # Wazuh API v4 does not expose raw alerts; a 404 is reported, never
            # substituted with stored JSONL data.
            try:
                rows = self.alerts(token, 20)
                base["alerts"] = {"available": True, "count": len(rows), "items": rows[:20]}
            except WazuhError as exc:
                base["alerts"] = {"available": False, "note": str(exc)[:200]}
        return base

    def alerts(self, token: str, limit: int = 20) -> list[dict]:
        body = self.get("/alerts", token, {"limit": max(1, min(int(limit), 100))})
        data = body.get("data") if isinstance(body, dict) else None
        items = data.get("affected_items", []) if isinstance(data, dict) else []
        return [x for x in items if isinstance(x, dict)]


def main() -> int:
    try:
        print(json.dumps(WazuhClient.from_env().status(), ensure_ascii=False))
    except WazuhError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
