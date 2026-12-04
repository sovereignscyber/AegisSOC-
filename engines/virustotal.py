#!/usr/bin/env python3
"""Read-only VirusTotal API v3 lookups for AegisSOC.

Only lookups of indicators already observed in SOC data are performed: no file
uploads, no URL/domain/hash scan submissions, no scanning of historical events.
TLS is always verified, proxies are ignored, responses are capped, and the API
key is never logged or returned in a result.
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

HOST = "www.virustotal.com"
BASE = "/api/v3"
TIMEOUT_S = 20.0
MAX_BYTES = 1_000_000
DEFAULT_TTL_S = 86400
DEFAULT_MIN_INTERVAL_S = 15.0  # conservative: VT public plan allows 4 requests/min
HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


class VTError(ValueError):
    """Invalid indicator or unsafe configuration."""


def key_from_env(env=None) -> str:
    env = os.environ if env is None else env
    return ((env.get("AEGIS_VT_API_KEY") or "").strip()
            or (env.get("VIRUSTOTAL_KEY") or "").strip())


def detect_type(value: str) -> str:
    """Return ip, domain, hash, url or raise VTError for an unusable indicator."""
    text = (value or "").strip()
    if not text or len(text) > 2048:
        raise VTError("indicator is empty or too long")
    parts = urlsplit(text)
    if parts.scheme in ("http", "https") and parts.netloc:
        return "url"
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", text):
        try:
            addr = ipaddress.IPv4Address(text)
        except ipaddress.AddressValueError:
            raise VTError("invalid IPv4 indicator") from None
        if not addr.is_global:
            raise VTError("private or reserved IP has no public reputation")
        return "ip"
    if HASH_RE.match(text):
        return "hash"
    if DOMAIN_RE.match(text.rstrip(".")):
        return "domain"
    raise VTError("indicator type is not supported")


def normalize_url(value: str) -> str:
    """Official VT URL identifier input: canonical URL without fragment."""
    parts = urlsplit((value or "").strip())
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise VTError("only http/https URLs are supported")
    host = parts.hostname.lower() if parts.hostname else ""
    if not host:
        raise VTError("URL has no host")
    default = (parts.scheme == "http" and parts.port == 80) or (
        parts.scheme == "https" and parts.port == 443)
    port = "" if default or parts.port is None else f":{parts.port}"
    userinfo = ""
    if parts.username:
        userinfo = parts.username
        if parts.password:
            userinfo += ":" + parts.password
        userinfo += "@"
    path = parts.path or "/"
    return urlunsplit((parts.scheme, userinfo + host + port, path, parts.query, ""))


def url_identifier(value: str) -> str:
    canonical = normalize_url(value)
    digest = hashlib.sha256(canonical.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


class VTClient:
    """Bounded, cached, read-only VT v3 client. One request per lookup."""

    def __init__(self, key: str, *, env=None, time_fn=time.monotonic,
                 timeout_s: float = TIMEOUT_S):
        if not (key or "").strip():
            raise VTError("VirusTotal API key is not configured")
        self._key = key
        env = os.environ if env is None else env
        try:
            self._ttl = max(0.0, float(env.get("AEGIS_VT_TTL") or DEFAULT_TTL_S))
            self._interval = max(0.0, float(env.get("AEGIS_VT_MIN_INTERVAL")
                                            or DEFAULT_MIN_INTERVAL_S))
        except ValueError:
            raise VTError("AEGIS_VT_TTL / AEGIS_VT_MIN_INTERVAL must be numbers") from None
        self._timeout = float(timeout_s)
        self._now = time_fn
        self._cache: dict[tuple[str, str], tuple[float, dict]] = {}
        self._last_request = 0.0
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        return cls(key_from_env(env), env=env)

    def _endpoint(self, kind: str, value: str) -> str:
        if kind == "url":
            return f"{BASE}/urls/{url_identifier(value)}"
        table = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}
        return f"{BASE}/{table[kind]}/{value}"

    def _get(self, path: str) -> tuple[int, dict | None, str | None]:
        conn = None
        try:
            conn = http.client.HTTPSConnection(
                HOST, 443, timeout=self._timeout, context=ssl.create_default_context())
            conn.request("GET", path, headers={
                "x-apikey": self._key, "Accept": "application/json"})
            resp = conn.getresponse()
            raw = resp.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                return resp.status, None, "oversize"
            payload = json.loads(raw.decode("utf-8", "replace"))
            return resp.status, payload if isinstance(payload, dict) else None, None
        except (socket.timeout, TimeoutError):
            return 0, None, "timeout"
        except (ssl.SSLError, OSError, http.client.HTTPException):
            return 0, None, "unavailable"
        except ValueError:
            return 0, None, "invalid_response"
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    @staticmethod
    def _parse(payload: dict) -> dict:
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        attrs = data.get("attributes") or {}
        if not isinstance(attrs, dict):
            attrs = {}
        raw_stats = attrs.get("last_analysis_stats") or {}
        if not isinstance(raw_stats, dict):
            raw_stats = {}
        stats = {k: raw_stats.get(k) for k in
                 ("malicious", "suspicious", "harmless", "undetected")
                 if isinstance(raw_stats.get(k), int)}
        total = sum(v for v in stats.values() if isinstance(v, int))
        detected = sum(stats.get(k, 0) or 0 for k in ("malicious", "suspicious"))
        if stats.get("malicious"):
            verdict = "malicious"
        elif stats.get("suspicious"):
            verdict = "suspicious"
        elif stats:
            verdict = "no_detection"
        else:
            verdict = "unknown"
        result = {
            "stats": stats,
            "total_engines": total or None,
            "threat_score": round(100.0 * detected / total, 1) if total else None,
            "verdict": verdict,
            "reputation": attrs.get("reputation"),
            "last_analysis_date": attrs.get("last_analysis_date"),
            "last_modification_date": attrs.get("last_modification_date"),
            "meaningful_name": attrs.get("meaningful_name"),
            "tags": attrs.get("tags")[:12] if isinstance(attrs.get("tags"), list) else [],
        }
        kind = data.get("type")
        gui_paths = {"ip_address": "ip-address", "domain": "domain", "file": "file", "url": "url"}
        ident = data.get("id")
        if kind in gui_paths and isinstance(ident, str) and ident:
            result["report_url"] = f"https://www.virustotal.com/gui/{gui_paths[kind]}/{ident}"
        return result

    def lookup(self, indicator: str) -> dict:
        kind = detect_type(indicator)
        value = url_identifier(indicator) if kind == "url" else (
            indicator.strip().lower() if kind in ("hash", "domain") else indicator.strip())
        cache_key = (kind, value)
        stamp = self._now()
        with self._lock:
            hit = self._cache.get(cache_key)
            if hit and stamp - hit[0] < self._ttl:
                result = dict(hit[1])
                result["cached"] = True
                return result
            wait = self._interval - (stamp - self._last_request)
            if wait > 0:
                time.sleep(wait)
            self._last_request = self._now()
        started = stamp
        status, payload, transport_error = self._get(self._endpoint(kind, value))
        result = {
            "indicator": indicator.strip()[:2048], "type": kind,
            "source": "virustotal", "cached": False,
            "lookup_at": datetime.now(timezone.utc).isoformat(),
            "latency_ms": max(0, int((self._now() - started) * 1000)),
        }
        if transport_error:
            result.update(status="failed", error=transport_error, verdict="unknown")
            return result
        if status == 404:
            result.update(status="not_found", verdict="unknown")
        elif status == 429:
            result.update(status="rate_limited", verdict="unknown")
        elif status in (401, 403):
            result.update(status="auth_error", http_status=status, verdict="unknown")
        elif status >= 400:
            result.update(status="http_error", http_status=status, verdict="unknown")
        elif status != 200 or payload is None:
            result.update(status="invalid_response", http_status=status, verdict="unknown")
        else:
            result.update(status="success", **self._parse(payload))
        if result["status"] in ("success", "not_found"):
            with self._lock:
                self._cache[cache_key] = (self._now(), dict(result))
        return result
