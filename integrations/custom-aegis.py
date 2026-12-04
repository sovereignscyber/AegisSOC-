#!/usr/bin/env python3
"""
custom-aegis - Wazuh -> AI / SOAR alert forwarder + IOC enrichment.

Wazuh calls this script for every alert that matches the <integration>
block.  The alert arrives as JSON on stdin:

    {"version":1,"integration":"custom-aegis","parameters":{},
     "alert":{...}}

What it does
------------
1. Filters by level / group (defence in depth - Wazuh already filters).
2. Labels the alert with the protected asset, the red-team flag, the
   ATT&CK technique ids + tactics and the related response actions.
3. Enriches IPv4 / domain / hash indicators through AbuseIPDB,
   VirusTotal and AlienVault OTX when API keys are configured.
4. Appends the enriched alert once per source alert to a local NDJSON file,
   using a small durable SQLite claim store to suppress follower replays.
5. POSTs the same JSON to AEGIS_WEBHOOK_URL with an optional
   HMAC-SHA256 signature, with retries and a failure queue.

Design constraints: short timeouts, never crash Wazuh, no third-party
Python packages, secrets never written to logs.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sqlite3
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
try:
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None

CONFIG_FILE = Path(os.environ.get("AEGIS_ENV_FILE", "/etc/aegis/aegis.env"))
STATE_DIR = Path(os.environ.get("AEGIS_STATE", "/var/lib/aegis"))
CACHE_FILE = STATE_DIR / "enrich-cache.json"
LOG_FILE = Path(os.environ.get("AEGIS_INTEGRATION_LOG",
                              "/var/ossec/logs/aegis-integration.log"))
NDJSON_FILE = Path(os.environ.get("AEGIS_NDJSON",
                                 "/var/ossec/logs/aegis-forward.jsonl"))
FAILED_FILE = Path(os.environ.get("AEGIS_FAILED",
                                 "/var/ossec/logs/aegis-forward.failed.jsonl"))
DEDUP_FILE = STATE_DIR / "forward-dedup.sqlite3"

CACHE_TTL = int(os.environ.get("AEGIS_CACHE_TTL", "3600"))
HTTP_TIMEOUT = float(os.environ.get("AEGIS_HTTP_TIMEOUT", "6"))
MAX_BYTES = 256 * 1024

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}$")
HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
IP_FIELDS = ("srcip", "dstip", "ipAddress", "destinationIp", "sourceIp",
             "id.orig_h", "id.resp_h")
DOMAIN_FIELDS = ("query", "queryName", "host", "hostname", "server_name",
                 "http.hostname", "dns.rrname", "url", "domain")
HASH_FIELDS = ("md5", "sha1", "sha256", "md5_after", "sha1_after",
               "sha256_after")

# Asset inventory + response evidence written by the installer / AR scripts.
ASSETS_FILE = Path(os.environ.get("AEGIS_ASSETS_FILE",
                                  "/etc/aegis/assets.json"))
RED_TEAM_FILE = Path(os.environ.get("AEGIS_RED_TEAM_LIST",
                                    "/var/ossec/etc/lists/red-team-ip"))
RESPONSE_FILE = Path(os.environ.get("AEGIS_RESPONSE_LOG",
                                    "/var/lib/aegis/response.jsonl"))

# A compact ATT&CK technique -> tactic map.  The AI receives both the
# technique IDs from the rule and the derived tactics, so it does not
# have to own a full ATT&CK dataset.
TACTIC_BY_TECHNIQUE = {
    "T1595": "reconnaissance", "T1592": "reconnaissance",
    "T1590": "reconnaissance", "T1591": "reconnaissance",
    "T1046": "discovery",
    "T1190": "initial-access", "T1203": "initial-access",
    "T1133": "initial-access", "T1566": "initial-access",
    "T1059": "execution", "T1106": "execution", "T1204": "execution",
    "T1053": "execution", "T1569": "execution",
    "T1547": "persistence", "T1543": "persistence", "T1546": "persistence",
    "T1136": "persistence", "T1137": "persistence", "T1505": "persistence",
    "T1068": "privilege-escalation", "T1548": "privilege-escalation",
    "T1055": "privilege-escalation", "T1134": "privilege-escalation",
    "T1574": "privilege-escalation",
    "T1562": "defense-evasion", "T1070": "defense-evasion",
    "T1078": "defense-evasion", "T1550": "defense-evasion",
    "T1218": "defense-evasion",
    "T1003": "credential-access", "T1558": "credential-access",
    "T1552": "credential-access", "T1110": "credential-access",
    "T1606": "credential-access",
    "T1087": "discovery", "T1083": "discovery", "T1018": "discovery",
    "T1021": "lateral-movement", "T1570": "lateral-movement",
    "T1071": "command-and-control", "T1105": "command-and-control",
    "T1568": "command-and-control", "T1573": "command-and-control",
    "T1041": "exfiltration", "T1048": "exfiltration",
    "T1020": "exfiltration", "T1567": "exfiltration",
    "T1486": "impact", "T1489": "impact", "T1490": "impact",
    "T1499": "impact", "T1485": "impact", "T1565": "impact",
    "T1649": "credential-access", "T1556": "defense-evasion",
    "T1210": "lateral-movement", "T1039": "collection",
}

# Order used to build a readable kill-chain for the AI timeline.
KILL_CHAIN_ORDER = (
    "reconnaissance", "discovery", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion",
    "credential-access", "lateral-movement", "collection",
    "command-and-control", "exfiltration", "impact",
)


# --------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------
def load_config() -> dict[str, str]:
    cfg: dict[str, str] = {}
    try:
        for line in CONFIG_FILE.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            value = value.strip().strip('"').strip("'")
            cfg[key.strip()] = value
    except OSError:
        pass
    # Environment wins over the file.
    for key in ("AEGIS_WEBHOOK_URL", "AEGIS_WEBHOOK_SECRET",
                "ABUSEIPDB_KEY", "VIRUSTOTAL_KEY", "OTX_KEY",
                "AEGIS_MIN_LEVEL"):
        if os.environ.get(key):
            cfg[key] = os.environ[key]
    return cfg


def log(msg: str) -> None:
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(f"{datetime.now(timezone.utc).isoformat()} {msg}\n")
    except OSError:
        pass


# --------------------------------------------------------------------------
# cache
# --------------------------------------------------------------------------
def load_cache() -> dict:
    try:
        data = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def save_cache(cache: dict) -> None:
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        if len(cache) > 5000:
            # Drop the oldest half.
            items = sorted(cache.items(), key=lambda kv: kv[1].get("_ts", 0))
            cache = dict(items[len(items) // 2:])
        tmp = CACHE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(cache, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, CACHE_FILE)
    except OSError:
        pass


# --------------------------------------------------------------------------
# HTTP helpers
# --------------------------------------------------------------------------
SSL_CTX = ssl.create_default_context()


def http_json(url: str, headers: dict[str, str] | None = None,
              timeout: float = HTTP_TIMEOUT) -> dict | None:
    req = urllib.request.Request(url, headers=headers or {},
                                 method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as r:
            raw = r.read(MAX_BYTES)
            return json.loads(raw.decode("utf-8", "replace"))
    except (urllib.error.URLError, urllib.error.HTTPError, ValueError,
            TimeoutError, OSError):
        return None


def cached(cache: dict, key: str, producer) -> dict | None:
    now = time.time()
    hit = cache.get(key)
    if isinstance(hit, dict) and now - hit.get("_ts", 0) < CACHE_TTL:
        return hit.get("value")
    value = producer()
    if value is not None:
        cache[key] = {"_ts": now, "value": value}
    return value


# --------------------------------------------------------------------------
# enrichment providers
# --------------------------------------------------------------------------
def enrich_ip(ip: str, cfg: dict, cache: dict) -> dict:
    out: dict = {}
    if not IP_RE.match(ip):
        return out

    key = cfg.get("ABUSEIPDB_KEY", "")
    if key:
        def abuse():
            q = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": "90"})
            data = http_json(
                f"https://api.abuseipdb.com/api/v2/check?{q}",
                {"Key": key, "Accept": "application/json"})
            d = (data or {}).get("data") or {}
            if not d:
                return None
            return {"score": d.get("abuseConfidenceScore"),
                    "reports": d.get("totalReports"),
                    "country": d.get("countryCode"),
                    "usage": d.get("usageType")}
        value = cached(cache, f"abuseipdb:{ip}", abuse)
        if value:
            out["abuseipdb"] = value

    key = cfg.get("VIRUSTOTAL_KEY", "")
    if key:
        def vt():
            data = http_json(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                {"x-apikey": key, "Accept": "application/json"})
            attrs = ((data or {}).get("data") or {}).get("attributes") or {}
            stats = attrs.get("last_analysis_stats") or {}
            if not stats:
                return None
            return {"malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "reputation": attrs.get("reputation"),
                    "asn": attrs.get("asn"),
                    "country": attrs.get("country")}
        value = cached(cache, f"vt:ip:{ip}", vt)
        if value:
            out["virustotal"] = value

    key = cfg.get("OTX_KEY", "")
    if key:
        def otx():
            data = http_json(
                f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general",
                {"X-OTX-API-KEY": key, "Accept": "application/json"})
            if not data:
                return None
            return {"pulses": (data.get("pulse_info") or {}).get("count", 0),
                    "country": data.get("country_name"),
                    "asn": data.get("asn")}
        value = cached(cache, f"otx:ip:{ip}", otx)
        if value:
            out["otx"] = value
    return out


def enrich_domain(domain: str, cfg: dict, cache: dict) -> dict:
    out: dict = {}
    if not DOMAIN_RE.match(domain):
        return out
    key = cfg.get("VIRUSTOTAL_KEY", "")
    if key:
        def vt():
            data = http_json(
                f"https://www.virustotal.com/api/v3/domains/{domain}",
                {"x-apikey": key, "Accept": "application/json"})
            attrs = ((data or {}).get("data") or {}).get("attributes") or {}
            stats = attrs.get("last_analysis_stats") or {}
            if not stats:
                return None
            return {"malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "reputation": attrs.get("reputation"),
                    "categories": list((attrs.get("categories") or {}).values())[:5]}
        value = cached(cache, f"vt:domain:{domain}", vt)
        if value:
            out["virustotal"] = value

    key = cfg.get("OTX_KEY", "")
    if key:
        def otx():
            data = http_json(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general",
                {"X-OTX-API-KEY": key, "Accept": "application/json"})
            if not data:
                return None
            return {"pulses": (data.get("pulse_info") or {}).get("count", 0)}
        value = cached(cache, f"otx:domain:{domain}", otx)
        if value:
            out["otx"] = value
    return out


def enrich_hash(file_hash: str, cfg: dict, cache: dict) -> dict:
    out: dict = {}
    if not HASH_RE.match(file_hash):
        return out
    key = cfg.get("VIRUSTOTAL_KEY", "")
    if key:
        def vt():
            data = http_json(
                f"https://www.virustotal.com/api/v3/files/{file_hash}",
                {"x-apikey": key, "Accept": "application/json"})
            attrs = ((data or {}).get("data") or {}).get("attributes") or {}
            stats = attrs.get("last_analysis_stats") or {}
            if not stats:
                return None
            return {"malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "type": attrs.get("type_description"),
                    "names": (attrs.get("names") or [])[:5]}
        value = cached(cache, f"vt:file:{file_hash}", vt)
        if value:
            out["virustotal"] = value
    return out


NET_KEYS_SRC = ("srcip", "src_ip", "sourceIp", "source_ip",
                "id.orig_h", "ipAddress")
NET_KEYS_DST = ("dstip", "dst_ip", "destinationIp", "destination_ip",
                "id.resp_h")


def flat_alert(alert: dict) -> dict[str, object]:
    """Flatten the interesting sub-objects of a Wazuh alert into one map."""
    data = alert.get("data") or {}
    win = data.get("win") or {}
    flat: dict[str, object] = {}
    for src in (data, win.get("eventdata") or {}, win.get("system") or {},
                alert.get("syscheck") or {}):
        if isinstance(src, dict):
            for key, value in src.items():
                if isinstance(value, (str, int, float)):
                    flat.setdefault(key, value)
    return flat


def _as_ip(value) -> str:
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if not IP_RE.match(value):
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""


def first_ip(flat: dict[str, object], keys) -> str:
    for key in keys:
        ip = _as_ip(flat.get(key))
        if ip:
            return ip
    return ""


def source_ip(alert: dict, flat: dict | None = None) -> str:
    return first_ip(flat if flat is not None else flat_alert(alert),
                    NET_KEYS_SRC)


def destination_ip(alert: dict, flat: dict | None = None) -> str:
    return first_ip(flat if flat is not None else flat_alert(alert),
                    NET_KEYS_DST)


def parse_time(value) -> datetime | None:
    """Parse the timestamp formats Wazuh emits, always returning UTC."""
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    m = re.search(r"([+-]\d{2})(\d{2})$", text)
    if m:
        text = text[:m.start()] + f"{m.group(1)}:{m.group(2)}"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def load_assets() -> dict[str, dict]:
    """Read /etc/aegis/assets.json (written by 65-aegis-integration.sh)."""
    try:
        raw = json.loads(ASSETS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    assets = raw.get("assets") if isinstance(raw, dict) else None
    if not isinstance(assets, dict):
        return {}
    out: dict[str, dict] = {}
    for ip, meta in assets.items():
        if isinstance(meta, dict):
            out[str(ip)] = dict(meta)
        elif isinstance(meta, str):
            out[str(ip)] = {"role": meta}
    return out


def asset_lookup(ip: str, assets: dict[str, dict]) -> dict:
    if not ip:
        return {}
    exact = assets.get(ip)
    if isinstance(exact, dict):
        return dict(exact)
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    for key, meta in assets.items():
        if "/" not in key:
            continue
        try:
            if addr in ipaddress.ip_network(key, strict=False):
                return dict(meta)
        except ValueError:
            continue
    return {}


def asset_entry(ip: str, assets: dict[str, dict]) -> dict:
    entry = asset_lookup(ip, assets) if ip else {}
    entry["ip"] = ip or None
    return entry


def load_red_team() -> list[str]:
    """Red-team sources from assets.json, falling back to the CDB list."""
    try:
        raw = json.loads(ASSETS_FILE.read_text(encoding="utf-8"))
        values = raw.get("red_team") if isinstance(raw, dict) else None
        if isinstance(values, list):
            cleaned = [str(v).strip() for v in values if str(v).strip()]
            if cleaned:
                return cleaned
    except (OSError, ValueError):
        pass
    out: list[str] = []
    try:
        for line in RED_TEAM_FILE.read_text(encoding="utf-8").splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                out.append(line.split(":", 1)[0].strip())
    except OSError:
        pass
    return out


def ip_in_any(ip: str, patterns: list[str]) -> bool:
    addr = _as_ip(ip)
    if not addr:
        return False
    try:
        obj = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for item in patterns:
        try:
            if "/" in item:
                if obj in ipaddress.ip_network(item, strict=False):
                    return True
            elif obj == ipaddress.ip_address(item.strip()):
                return True
        except ValueError:
            continue
    return False


def tactics_for(technique_ids) -> list[str]:
    if isinstance(technique_ids, str):
        technique_ids = [technique_ids]
    seen: set[str] = set()
    for item in technique_ids or []:
        base = str(item).strip().upper()
        if not base:
            continue
        tactic = TACTIC_BY_TECHNIQUE.get(base)
        if not tactic and "." in base:
            tactic = TACTIC_BY_TECHNIQUE.get(base.split(".", 1)[0])
        if tactic:
            seen.add(tactic)
    return [t for t in KILL_CHAIN_ORDER if t in seen]


def severity_label(level: int) -> str:
    if level >= 13:
        return "emergency"
    if level >= 10:
        return "critical"
    if level >= 7:
        return "high"
    if level >= 4:
        return "medium"
    if level > 0:
        return "low"
    return "info"


def incident_key(rule_id: str, agent_name: str, ip: str) -> str:
    """Must match active-response/wazuh-*.sh so evidence correlates."""
    material = f"{rule_id or 'unknown'}|{agent_name or 'unknown'}|{ip or '-'}"
    return hashlib.sha256(
        material.encode("utf-8", "replace")).hexdigest()[:16]


def event_hash(alert: dict, rule: dict, agent: dict, primary: str) -> str:
    h = hashlib.sha256()
    for part in (str(rule.get("id", "")),
                 str(agent.get("name") or agent.get("id") or ""),
                 str(alert.get("timestamp", "")), str(primary or ""),
                 str(alert.get("full_log", ""))[:512]):
        h.update(part.encode("utf-8", "replace"))
        h.update(b"\x1f")
    return h.hexdigest()[:32]


def recent_responses(key: str, limit: int = 20) -> list[dict]:
    """Response evidence recorded by the Active Response scripts."""
    if not key:
        return []
    try:
        with RESPONSE_FILE.open("r", encoding="utf-8",
                                errors="replace") as fh:
            lines = fh.readlines()[-500:]
    except OSError:
        return []
    found: list[dict] = []
    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict) or rec.get("incident_key") != key:
            continue
        found.append({k: rec.get(k) for k in
                      ("ts", "action", "status", "timeout_seconds",
                       "tool", "rule_id", "agent", "description")})
        if len(found) >= limit:
            break
    found.reverse()
    return found


def collect_indicators(alert: dict) -> dict[str, list[str]]:
    flat = flat_alert(alert)

    ips, domains, hashes = set(), set(), set()
    for field in IP_FIELDS:
        v = flat.get(field)
        if isinstance(v, str) and IP_RE.match(v.strip()):
            ips.add(v.strip())
    for field in DOMAIN_FIELDS:
        v = flat.get(field)
        if not isinstance(v, str):
            continue
        v = v.strip()
        if v.startswith(("http://", "https://")):
            v = urllib.parse.urlparse(v).hostname or ""
        if DOMAIN_RE.match(v):
            domains.add(v.lower())
    for field in HASH_FIELDS:
        v = flat.get(field)
        if isinstance(v, str) and HASH_RE.match(v.strip()):
            hashes.add(v.strip().lower())
    return {"ip": sorted(ips)[:5], "domain": sorted(domains)[:5],
            "hash": sorted(hashes)[:5]}


# --------------------------------------------------------------------------
# forwarding
# --------------------------------------------------------------------------
def append_line(path: Path, payload: dict) -> bool:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False,
                                separators=(",", ":")) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return True
    except OSError as exc:
        log(f"cannot write {path}: {exc}")
        return False


@contextlib.contextmanager
def _write_lock(path: Path):
    """Serialize check/append/claim across producer processes."""
    lock = path.with_name(path.name + ".lock")
    lock.parent.mkdir(parents=True, exist_ok=True)
    with lock.open("a+") as fh:
        if msvcrt is not None and not lock.stat().st_size:
            fh.write("x")
            fh.flush()
        if fcntl is not None:
            fcntl.flock(fh, fcntl.LOCK_EX)
        elif msvcrt is not None:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(fh, fcntl.LOCK_UN)
            elif msvcrt is not None:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)


def payload_fingerprint(payload: dict) -> str:
    """Stable identity of the source alert, excluding replay-varying fields."""
    core = {
        "event_id": str(payload.get("event_id") or ""),
        "timestamp": payload.get("timestamp"),
        "rule": payload.get("rule"),
        "agent": payload.get("agent"),
        "data": payload.get("data"),
        "full_log": payload.get("full_log"),
        "location": payload.get("location"),
        "manager": payload.get("manager"),
    }
    text = json.dumps(core, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _dedup_db() -> sqlite3.Connection:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DEDUP_FILE), timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS forwarded (
            event_id TEXT NOT NULL,
            identity TEXT NOT NULL,
            PRIMARY KEY (event_id, identity)
        );
        CREATE TABLE IF NOT EXISTS pending (
            event_id TEXT NOT NULL,
            identity TEXT NOT NULL,
            payload  TEXT NOT NULL,
            PRIMARY KEY (event_id, identity)
        );
        """
    )
    conn.commit()
    return conn


def _bootstrap_dedup(conn: sqlite3.Connection) -> None:
    """Import an existing NDJSON feed once so pre-fix rows stay authoritative."""
    conn.execute("BEGIN IMMEDIATE")
    if conn.execute("SELECT 1 FROM meta WHERE key='bootstrapped'").fetchone():
        conn.rollback()
        return
    if NDJSON_FILE.exists():
        with NDJSON_FILE.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(row, dict):
                    continue
                conn.execute(
                    "INSERT OR IGNORE INTO forwarded (event_id, identity)"
                    " VALUES (?,?)",
                    (str(row.get("event_id") or ""), payload_fingerprint(row)))
    conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('bootstrapped','1')")
    conn.commit()


def _ndjson_has_identity(identity: str) -> bool:
    if not NDJSON_FILE.exists():
        return False
    with NDJSON_FILE.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict) and payload_fingerprint(row) == identity:
                return True
    return False


def _claim_forward_unlocked(payload: dict) -> tuple[bool, dict | None]:
    """Append once per source alert. Returns (accepted, payload_to_post)."""
    identity = payload_fingerprint(payload)
    event_id = str(payload.get("event_id") or "")
    conn = _dedup_db()
    try:
        _bootstrap_dedup(conn)
        while True:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute(
                    "SELECT 1 FROM forwarded WHERE event_id=? AND identity=?",
                    (event_id, identity)).fetchone():
                conn.rollback()
                return False, None
            pending = conn.execute(
                "SELECT payload FROM pending WHERE event_id=? AND identity=?",
                (event_id, identity)).fetchone()
            if pending is None:
                conn.execute(
                    "INSERT INTO pending (event_id, identity, payload) VALUES (?,?,?)",
                    (event_id, identity,
                     json.dumps(payload, ensure_ascii=False, separators=(",", ":"))))
                conn.commit()
                break

            # A previous process claimed but crashed before finishing. The stored
            # payload is the authoritative first copy, not this replay's copy.
            stored = json.loads(pending[0])
            already_written = _ndjson_has_identity(identity)
            if not already_written and not append_line(NDJSON_FILE, stored):
                conn.rollback()
                return False, None
            conn.execute(
                "INSERT OR IGNORE INTO forwarded (event_id, identity) VALUES (?,?)",
                (event_id, identity))
            conn.execute(
                "DELETE FROM pending WHERE event_id=? AND identity=?",
                (event_id, identity))
            conn.commit()
            return (not already_written), stored

        if not append_line(NDJSON_FILE, payload):
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "DELETE FROM pending WHERE event_id=? AND identity=?",
                (event_id, identity))
            conn.commit()
            return False, None
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT OR IGNORE INTO forwarded (event_id, identity) VALUES (?,?)",
            (event_id, identity))
        conn.execute(
            "DELETE FROM pending WHERE event_id=? AND identity=?",
            (event_id, identity))
        conn.commit()
        return True, payload
    finally:
        conn.close()


def claim_forward(payload: dict) -> tuple[bool, dict | None]:
    with _write_lock(DEDUP_FILE):
        return _claim_forward_unlocked(payload)


def post_webhook(url: str, body: bytes, secret: str) -> bool:
    headers = {"Content-Type": "application/json",
               "User-Agent": "AegisSOC-Forwarder/3.0",
               "X-Aegis-Event": "wazuh-alert"}
    if secret:
        headers["X-Aegis-Signature"] = "sha256=" + hmac.new(
            secret.encode(), body, hashlib.sha256).hexdigest()
    delay = 1.0
    for attempt in range(1, 4):
        req = urllib.request.Request(url, data=body, headers=headers,
                                     method="POST")
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT,
                                        context=SSL_CTX) as resp:
                if 200 <= resp.status < 300:
                    return True
                log(f"webhook HTTP {resp.status} (attempt {attempt})")
        except (urllib.error.URLError, urllib.error.HTTPError,
                TimeoutError, OSError) as exc:
            log(f"webhook error (attempt {attempt}): {exc}")
        time.sleep(delay)
        delay *= 2
    return False


def main() -> int:
    try:
        raw = sys.stdin.read(MAX_BYTES)
        envelope = json.loads(raw) if raw.strip() else {}
    except ValueError as exc:
        log(f"invalid JSON on stdin: {exc}")
        return 0

    alert = envelope.get("alert") or {}
    if not isinstance(alert, dict) or not alert:
        log("no alert in envelope")
        return 0

    cfg = load_config()
    try:
        min_level = int(cfg.get("AEGIS_MIN_LEVEL", "7"))
    except ValueError:
        min_level = 7
    rule = alert.get("rule") or {}
    if not isinstance(rule, dict):
        rule = {}
    try:
        level = int(rule.get("level", 0) or 0)
    except (TypeError, ValueError):
        level = 0
    if level < min_level:
        return 0

    cache = load_cache()
    indicators = collect_indicators(alert)
    enrichment: dict = {}
    for ip in indicators["ip"]:
        data = enrich_ip(ip, cfg, cache)
        if data:
            enrichment.setdefault("ip", {})[ip] = data
    for domain in indicators["domain"]:
        data = enrich_domain(domain, cfg, cache)
        if data:
            enrichment.setdefault("domain", {})[domain] = data
    for h in indicators["hash"]:
        data = enrich_hash(h, cfg, cache)
        if data:
            enrichment.setdefault("hash", {})[h] = data
    save_cache(cache)

    payload_assets = load_assets()
    red_team_sources = load_red_team()
    flat = flat_alert(alert)

    agent = alert.get("agent") or {}
    if not isinstance(agent, dict):
        agent = {}
    agent_name = str(agent.get("name") or agent.get("id") or "")
    agent_ip = _as_ip(agent.get("ip"))

    src_ip = source_ip(alert, flat)
    dst_ip = destination_ip(alert, flat)
    target_ip = dst_ip or agent_ip
    primary = src_ip or dst_ip or agent_ip
    if not primary:
        indicator_ips = indicators.get("ip") or []
        primary = indicator_ips[0] if indicator_ips else ""

    rule_id = str(rule.get("id") or "")
    mitre = rule.get("mitre") or {}
    if not isinstance(mitre, dict):
        mitre = {}
    technique_ids = mitre.get("id") or []
    if isinstance(technique_ids, str):
        technique_ids = [technique_ids]
    technique_ids = [str(t).strip() for t in technique_ids if str(t).strip()]
    tactics = tactics_for(technique_ids)

    now = datetime.now(timezone.utc)
    alert_dt = parse_time(alert.get("timestamp"))
    detection_latency = None
    if alert_dt:
        detection_latency = round(max(0.0, (now - alert_dt).total_seconds()), 3)

    key = incident_key(rule_id, agent_name, primary)
    responses = recent_responses(key)
    time_to_contain = None
    for action in responses:
        action_ts = parse_time(action.get("ts"))
        if alert_dt and action_ts:
            action["delay_seconds"] = round(
                max(0.0, (action_ts - alert_dt).total_seconds()), 3)
        else:
            action["delay_seconds"] = None
        if (time_to_contain is None
                and action.get("action") in ("block_ip", "isolate_host")
                and action.get("status") == "success"
                and action["delay_seconds"] is not None):
            time_to_contain = action["delay_seconds"]

    target_asset = asset_entry(target_ip, payload_assets)
    source_asset = asset_entry(src_ip, payload_assets)
    agent_asset = asset_entry(agent_ip, payload_assets)

    asset = {
        "role": target_asset.get("role") or agent_asset.get("role")
                or "unknown",
        "criticality": target_asset.get("criticality")
                       or agent_asset.get("criticality"),
        "protected": bool(target_asset.get("role")
                          or agent_asset.get("role")),
        "target": target_asset,
        "source": source_asset,
        "agent": {**agent_asset, "id": agent.get("id"),
                  "name": agent.get("name") or None},
    }

    red_match = ""
    if src_ip and ip_in_any(src_ip, red_team_sources):
        red_match = src_ip
    elif agent_ip and ip_in_any(agent_ip, red_team_sources):
        red_match = agent_ip

    groups = rule.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    red_team = {
        "is_red_team": bool(red_match) or any(
            "red_team" in str(g) for g in groups),
        "matched_ip": red_match or None,
        "sources": red_team_sources[:25],
    }

    correlation_keys: list[str] = []
    if rule_id:
        correlation_keys.append(f"rule:{rule_id}")
    if agent_name:
        correlation_keys.append(f"agent:{agent_name}")
    if src_ip:
        correlation_keys.append(f"src:{src_ip}")
    if dst_ip:
        correlation_keys.append(f"dst:{dst_ip}")
    for technique in technique_ids:
        correlation_keys.append(f"technique:{technique}")

    manager = alert.get("manager") or {}
    if not isinstance(manager, dict):
        manager = {}

    payload = {
        "schema": "aegis.alert.v3",
        "event_id": event_hash(alert, rule, agent, primary),
        "incident_key": key,
        "forwarded_at": now.isoformat(),
        "source": "wazuh",
        "manager": manager.get("name"),
        "agent": agent,
        "rule": rule,
        "severity": {"level": level, "label": severity_label(level)},
        "timestamps": {
            "alert": alert.get("timestamp"),
            "alert_utc": alert_dt.isoformat() if alert_dt else None,
            "forwarded_utc": now.isoformat(),
            "detection_latency_seconds": detection_latency,
        },
        "asset": asset,
        "red_team": red_team,
        "mitre": {
            "technique_ids": technique_ids,
            "tactics": tactics,
            "kill_chain_stage": tactics[0] if tactics else None,
        },
        "correlation": {"keys": correlation_keys},
        "response": {
            "has_actions": bool(responses),
            "actions": responses,
            "time_to_contain_seconds": time_to_contain,
        },
        "location": alert.get("location"),
        "timestamp": alert.get("timestamp"),
        "data": alert.get("data", {}),
        "full_log": alert.get("full_log", ""),
        "indicators": indicators,
        "enrichment": enrichment,
    }

    accepted, emitted = claim_forward(payload)
    if not accepted:
        log(f"duplicate event suppressed (rule {rule_id})")
        return 0

    url = (cfg.get("AEGIS_WEBHOOK_URL") or "").strip()
    if not url:
        return 0

    body = json.dumps(emitted, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")
    if not post_webhook(url, body, cfg.get("AEGIS_WEBHOOK_SECRET", "")):
        append_line(FAILED_FILE, emitted)
        log(f"alert queued as failed (rule {rule.get('id')})")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # never break the manager
        log(f"unhandled error: {exc}")
        raise SystemExit(0)
