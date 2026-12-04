#!/usr/bin/env python3
"""AegisSOC network detection engine.

Turns raw Suricata ``eve.json``, Zeek logs and the ``aegis.alert.v3`` feed into
normalized ``aegis.net.v1`` events, explainable ``aegis.detection.v1`` findings
and an asset inventory.

Design rules (PYTHON-ENGINES-SPECIFICATION.md §0):

* stdlib only, no network access, no shell
* a detection is a *suspicious pattern with evidence*, never a claim of
  compromise: ``confirmed`` is always false, confidence is explicit
* MITRE ids are attached only by the detector that observed the behaviour,
  never generated freely

Run::

    python engines/netdetect.py --input triage-data/feed.jsonl
    python engines/netdetect.py --input /var/log/suricata/eve.json --json
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_EVENT = "aegis.net.v1"
SCHEMA_DETECTION = "aegis.detection.v1"
ENGINE = "aegis-netdetect/1"

INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 os.environ.get("AEGIS_INTERNAL_NETS", "192.0.2.0/24").split(",")
                 if n.strip()]
SERVICE_PORTS = {22, 135, 139, 445, 3389, 5985, 5986, 5900}
FORWARDER_ROOT = Path(__file__).resolve().parent.parent

AUTH_FAIL_WORDS = ("authentication failure", "failed", "invalid user",
                   "brute force", "enumeration", "denied")
AUTH_OK_WORDS = ("authentication success", "successful", "accepted")


# ------------------------------------------------------------------ helpers ---
def _f(value, default=None):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _i(value, default=0):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def parse_ts(value) -> datetime | None:
    """Accept ISO-8601 with/without zone, Zeek epoch floats, and return UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    text = str(value).strip()
    try:
        return datetime.fromtimestamp(float(text), tz=timezone.utc)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def is_internal(ip: str | None) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return any(addr in net for net in INTERNAL_NETS)


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _name(value) -> str:
    """Suricata emits rule text with HTML entities; store it plainly."""
    text = str(value or "")
    for raw, plain in (("&lt;", "<"), ("&gt;", ">"), ("&amp;", "&"),
                       ("&quot;", '"'), ("&#39;", "'")):
        text = text.replace(raw, plain)
    return text.strip()


def _ref(rec: dict, origin: str) -> str:
    for key in ("event_id", "flow_id", "uid"):
        if rec.get(key):
            return f"{origin}:{rec[key]}"
    blob = json.dumps(rec, sort_keys=True, ensure_ascii=False)[:400]
    return f"{origin}:{hashlib.sha1(blob.encode()).hexdigest()[:16]}"


def _auth_outcome(rule_id: str, description: str) -> str | None:
    text = description.lower()
    if any(w in text for w in AUTH_FAIL_WORDS):
        return "failure"
    if any(w in text for w in AUTH_OK_WORDS):
        return "success"
    return None


def _mitre(value) -> list:
    """Wazuh ``rule.mitre.id`` is a string or a list; keep the ids in order."""
    if isinstance(value, dict):
        value = value.get("id")
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return []
    return [str(item).strip() for item in value if str(item).strip()][:16]


# --------------------------------------------------------------- normalize ---
def normalize(rec: dict) -> dict | None:
    """One raw record -> one aegis.net.v1 event, or None when it has no shape we know."""
    if not isinstance(rec, dict):
        return None
    if "id.orig_h" in rec or "_path" in rec:
        return _normalize_zeek(rec)
    if rec.get("event_type") and ("src_ip" in rec or "dest_ip" in rec):
        return _normalize_suricata(rec)
    if str(rec.get("schema") or "").startswith("aegis.alert"):
        return _normalize_alert(rec)
    return None


def _normalize_suricata(rec: dict) -> dict:
    alert = rec.get("alert") if isinstance(rec.get("alert"), dict) else {}
    flow = rec.get("flow") if isinstance(rec.get("flow"), dict) else {}
    dns = rec.get("dns") if isinstance(rec.get("dns"), dict) else {}
    http = rec.get("http") if isinstance(rec.get("http"), dict) else {}
    query = ""
    if dns.get("queries"):
        entries = dns["queries"] if isinstance(dns["queries"], list) else []
        if entries and isinstance(entries[0], dict):
            query = str(entries[0].get("rrname") or "")
    return {
        "schema": SCHEMA_EVENT,
        "ref": _ref(rec, "suricata"),
        "ts": iso(parse_ts(rec.get("timestamp"))),
        "origin": "suricata",
        "kind": "alert" if alert else str(rec.get("event_type") or "flow"),
        "src_ip": rec.get("src_ip"),
        "src_port": _i(rec.get("src_port"), None),
        "dst_ip": rec.get("dest_ip"),
        "dst_port": _i(rec.get("dest_port"), None),
        "proto": str(rec.get("proto") or "").lower() or None,
        "app": rec.get("app_proto"),
        "bytes_out": _i(flow.get("bytes_toserver"), None),
        "bytes_in": _i(flow.get("bytes_toclient"), None),
        "duration": _f(flow.get("age")),
        "signature_id": _i(alert.get("signature_id"), None),
        "signature": _name(alert.get("signature")),
        "severity": _i(alert.get("severity"), None),
        "rule_id": None,
        "domain": query.lower() or str(http.get("hostname") or "").lower() or None,
        "uri": http.get("url"),
        "method": http.get("http_method"),
        "auth": None,
        "mitre": [],
    }


def _normalize_zeek(rec: dict) -> dict:
    kind = str(rec.get("_path") or "conn").lower()
    if kind == "ssl":
        kind = "tls"
    dns = rec if kind == "dns" else {}
    http = rec if kind == "http" else {}
    query = str(dns.get("query") or "")
    return {
        "schema": SCHEMA_EVENT,
        "ref": _ref(rec, "zeek"),
        "ts": iso(parse_ts(rec.get("ts"))),
        "origin": "zeek",
        "kind": kind,
        "src_ip": rec.get("id.orig_h"),
        "src_port": _i(rec.get("id.orig_p"), None),
        "dst_ip": rec.get("id.resp_h"),
        "dst_port": _i(rec.get("id.resp_p"), None),
        "proto": str(rec.get("proto") or "").lower() or None,
        "app": rec.get("service") or (dns.get("qtype_name") if kind == "dns" else None),
        "bytes_out": _i(rec.get("orig_bytes"), None),
        "bytes_in": _i(rec.get("resp_bytes"), None),
        "duration": _f(rec.get("duration")),
        "signature_id": None,
        "signature": _name(rec.get("note") or rec.get("msg")) or None,
        "severity": None,
        "rule_id": None,
        "domain": query.lower() or str(http.get("host") or "").lower() or
                  str(rec.get("server_name") or "").lower() or None,
        "uri": http.get("uri"),
        "method": http.get("method"),
        "auth": None,
        "mitre": [],
    }


def _normalize_alert(rec: dict) -> dict:
    data = rec.get("data") if isinstance(rec.get("data"), dict) else {}
    rule = rec.get("rule") if isinstance(rec.get("rule"), dict) else {}
    asset = rec.get("asset") if isinstance(rec.get("asset"), dict) else {}
    # Suricata alerts reach us with the raw eve.json in full_log; prefer it.
    full = rec.get("full_log")
    embedded = None
    if isinstance(full, str) and full.lstrip().startswith("{"):
        try:
            embedded = json.loads(full)
        except ValueError:
            embedded = None
    net = _normalize_suricata(embedded) if isinstance(embedded, dict) and \
        embedded.get("event_type") else None
    source = asset.get("source") if isinstance(asset.get("source"), dict) else {}
    target = asset.get("target") if isinstance(asset.get("target"), dict) else {}
    src_ip = (net or {}).get("src_ip") or data.get("src_ip") or source.get("ip")
    dst_ip = (net or {}).get("dst_ip") or data.get("dest_ip") or target.get("ip")
    description = _name(rule.get("description"))
    return {
        "schema": SCHEMA_EVENT,
        "ref": _ref(rec, "alert"),
        "ts": iso(parse_ts(rec.get("timestamp") or rec.get("forwarded_at"))),
        "origin": "alert",
        "kind": str((net or {}).get("kind") or "alert"),
        "src_ip": src_ip,
        "src_port": (net or {}).get("src_port") or _i(data.get("src_port"), None),
        "dst_ip": dst_ip,
        "dst_port": (net or {}).get("dst_port") or _i(data.get("dest_port"), None),
        "proto": (net or {}).get("proto") or (data.get("proto") or "").lower() or None,
        "app": (net or {}).get("app"),
        "bytes_out": (net or {}).get("bytes_out"),
        "bytes_in": (net or {}).get("bytes_in"),
        "duration": (net or {}).get("duration"),
        "signature_id": (net or {}).get("signature_id"),
        "signature": (net or {}).get("signature") or description or None,
        "severity": _i(rule.get("level"), None),
        "rule_id": str(rule.get("id") or "") or None,
        "domain": (net or {}).get("domain"),
        "uri": (net or {}).get("uri"),
        "method": (net or {}).get("method"),
        "auth": _auth_outcome(str(rule.get("id") or ""), description),
        "mitre": _mitre(rule.get("mitre")),
    }


# --------------------------------------------------------------- detection ---
def _detection(key, name, severity, confidence, summary, refs, *, src=None,
               dst=None, mitre=None, window=None, steps=None, count=0) -> dict:
    refs = [str(r) for r in refs][:40]
    digest = hashlib.sha1(("|".join([key] + sorted(refs))).encode()).hexdigest()[:16]
    return {
        "schema": SCHEMA_DETECTION,
        "engine": ENGINE,
        "detection_id": digest,
        "name": name,
        "severity": severity,
        "confidence": round(confidence, 2),
        "confirmed": False,
        "confidence_note": "suspicious pattern; requires analyst confirmation",
        "summary": summary,
        "count": count or len(refs),
        "src": src or {},
        "dst": dst or {},
        "window": window or {},
        "evidence": refs,
        "mitre": mitre or [],
        "recommended_investigation": steps or [],
    }


def _burst(times: list[datetime], window_s: float) -> list[datetime]:
    """Largest cluster of timestamps that fits inside window_s."""
    times = sorted(times)
    best, j = [], 0
    for i, current in enumerate(times):
        while (current - times[j]).total_seconds() > window_s:
            j += 1
        if i - j + 1 > len(best):
            best = times[j:i + 1]
    return best


def _one_per(events, key):
    groups = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    return groups


def detect_port_scan(events, window_s=120, min_ports=15) -> list[dict]:
    out = []
    def key(e):
        return (e.get("src_ip"), e.get("dst_ip"))
    for (src, dst), group in _one_per(
            [e for e in events if e.get("dst_port") and e.get("ts")], key).items():
        if not src or not dst:
            continue
        ports = {e["dst_port"] for e in group}
        if len(ports) < min_ports:
            continue
        cluster = _burst([parse_ts(e["ts"]) for e in group], window_s)
        if len(cluster) < min_ports:
            continue
        window_events = [e for e in group
                         if parse_ts(e["ts"]) and parse_ts(e["ts"]) in cluster]
        out.append(_detection(
            "port_scan", "Port scan pattern", "High" if len(ports) >= 40 else "Medium",
            0.55,
            f"{len(ports)} distinct destination ports from {src} to {dst} "
            f"within {window_s}s",
            [e["ref"] for e in window_events],
            src={"ip": src}, dst={"ip": dst, "ports": sorted(ports)[:20]},
            mitre=[{"id": "T1046", "name": "Network Service Discovery",
                    "observed": True,
                    "basis": f"{len(ports)} distinct ports on one target in {window_s}s"}],
            window={"start": iso(cluster[0]), "end": iso(cluster[-1])},
            steps=["Confirm the source host owner and whether a scan was sanctioned",
                   "Review follow-up connections to the discovered ports",
                   "Check Suricata signatures on the same flow_id set"],
        ))
    return out


def detect_auth_burst(events, window_s=300, min_failures=10) -> list[dict]:
    out = []
    failures = [e for e in events if e.get("auth") == "failure" and e.get("ts")]
    for src, group in _one_per(failures, lambda e: e.get("src_ip") or "?").items():
        cluster = _burst([parse_ts(e["ts"]) for e in group], window_s)
        if len(cluster) < min_failures:
            continue
        hits = [e for e in group if parse_ts(e["ts"]) in cluster]
        users = {str((e.get("signature") or "")) for e in hits}
        out.append(_detection(
            "auth_burst", "Authentication failure burst",
            "High" if len(hits) >= 20 else "Medium", 0.7,
            f"{len(hits)} authentication failures from {src} in {window_s}s",
            [e["ref"] for e in hits], src={"ip": src},
            mitre=[{"id": "T1110", "name": "Brute Force", "observed": True,
                    "basis": f"{len(hits)} failed authentications from one source"}],
            window={"start": iso(cluster[0]), "end": iso(cluster[-1])},
            steps=["Check for a successful login from the same source in the next hour",
                   "Verify the targeted account and whether it is privileged",
                   "Decide on a temporary block with analyst approval"],
        ))
    return out


def detect_beaconing(events, min_conns=6, max_cv=0.3) -> list[dict]:
    out = []
    flows = [e for e in events
             if e.get("kind") in ("conn", "flow") and e.get("ts") and e.get("dst_port")]
    for (src, dst, port), group in _one_per(
            flows, lambda e: (e.get("src_ip"), e.get("dst_ip"), e.get("dst_port"))).items():
        stamps = sorted({e["ts"] for e in group})
        if len(stamps) < min_conns:
            continue
        times = [parse_ts(s) for s in stamps]
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        if len(gaps) < min_conns - 1:
            continue
        mean = sum(gaps) / len(gaps)
        if not 20 <= mean <= 600:
            continue
        variance = sum((g - mean) ** 2 for g in gaps) / len(gaps)
        cv = math.sqrt(variance) / mean if mean else 1.0
        if cv > max_cv:
            continue
        out.append(_detection(
            "beaconing", "Periodic outbound connection (possible beacon)",
            "Medium", 0.45,
            f"{len(stamps)} connections {src} -> {dst}:{port} every ~{mean:.0f}s "
            f"(CV {cv:.2f})",
            [e["ref"] for e in group],
            src={"ip": src}, dst={"ip": dst, "port": port},
            mitre=[{"id": "T1071", "name": "Application Layer Protocol",
                    "observed": False,
                    "basis": "regular interval only; no payload inspection"}],
            window={"start": stamps[0], "end": stamps[-1]},
            steps=["Resolve the destination reputation and ownership",
                   "Inspect the payload protocol and TLS SNI if available",
                   "Compare with the host's normal egress baseline"],
        ))
    return out


def detect_dns_anomaly(events, min_hits=5, label_len=40, min_entropy=3.7) -> list[dict]:
    out = []
    queries = [e for e in events if e.get("kind") == "dns" and e.get("domain")]
    flagged = []
    for e in queries:
        domain = e["domain"]
        label = domain.split(".")[0]
        if len(label) >= label_len or (len(label) >= 20 and entropy(label) >= min_entropy):
            flagged.append(e)
    for (src, base), group in _one_per(
            flagged, lambda e: (e.get("src_ip"), ".".join(e["domain"].split(".")[-2:]))).items():
        single = any(len(e["domain"].split(".")[0]) >= 60 for e in group)
        if len(group) < min_hits and not single:
            continue
        out.append(_detection(
            "dns_tunnel", "Suspicious DNS labels (possible tunnelling)",
            "Medium", 0.4,
            f"{len(group)} high-entropy/long DNS labels from {src} under {base}",
            [e["ref"] for e in group], src={"ip": src}, dst={"domain": base},
            mitre=[{"id": "T1071.004", "name": "DNS", "observed": False,
                    "basis": "label length/entropy only; no response analysis"}],
            window={"start": min(e["ts"] for e in group), "end": max(e["ts"] for e in group)},
            steps=["Check query volume and NXDOMAIN ratio for the domain",
                   "Compare the parent domain age and reputation",
                   "Capture DNS responses to confirm data exfiltration"],
        ))
    return out


def detect_exfil(events, min_bytes=10_000_000) -> list[dict]:
    out = []
    for e in events:
        if not e.get("bytes_out") or e["bytes_out"] < min_bytes:
            continue
        if is_internal(e.get("dst_ip")) or not e.get("dst_ip"):
            continue
        out.append(_detection(
            "exfil_volume", "Large outbound transfer to an external host",
            "High", 0.5,
            f"{e['bytes_out']} bytes sent {e.get('src_ip')} -> {e.get('dst_ip')}"
            f":{e.get('dst_port')}",
            [e["ref"]], src={"ip": e.get("src_ip")},
            dst={"ip": e.get("dst_ip"), "port": e.get("dst_port")},
            mitre=[{"id": "T1041", "name": "Exfiltration Over C2 Channel",
                    "observed": False, "basis": "volume threshold only"}],
            window={"start": e.get("ts"), "end": e.get("ts")},
            steps=["Identify the process that owns the connection",
                   "Check whether the destination is a known backup/cloud endpoint",
                   "Correlate with file access events on the source host"],
        ))
    return out


def detect_lateral(events, window_s=600, min_hosts=4) -> list[dict]:
    out = []
    candidates = [e for e in events
                  if e.get("dst_port") in SERVICE_PORTS and e.get("dst_ip")
                  and is_internal(e.get("src_ip")) and is_internal(e.get("dst_ip"))
                  and e.get("ts")]
    for src, group in _one_per(candidates, lambda e: e.get("src_ip")).items():
        cluster = _burst([parse_ts(e["ts"]) for e in group], window_s)
        hits = [e for e in group if parse_ts(e["ts"]) in cluster]
        hosts = {e["dst_ip"] for e in hits}
        if len(hosts) < min_hosts:
            continue
        out.append(_detection(
            "lateral_movement", "One host reaching many internal service ports",
            "Medium", 0.45,
            f"{src} connected to {len(hosts)} internal hosts on service ports "
            f"within {window_s}s",
            [e["ref"] for e in hits], src={"ip": src},
            dst={"hosts": sorted(hosts)[:15]},
            mitre=[{"id": "T1021", "name": "Remote Services", "observed": True,
                    "basis": f"{len(hosts)} internal destinations on administration ports"}],
            window={"start": iso(cluster[0]), "end": iso(cluster[-1])},
            steps=["Identify the account used on each destination",
                   "Check whether the source is an admin/jump host",
                   "Confirm with the asset owner before containment"],
        ))
    return out


def detect_ioc(events, iocs: dict) -> list[dict]:
    out = []
    for e in events:
        for side in ("src_ip", "dst_ip"):
            ip = e.get(side)
            for list_name, values in iocs.items():
                if ip and ip in values:
                    out.append(_detection(
                        f"ioc:{list_name}", f"Indicator match ({list_name})",
                        "High", 0.8,
                        f"{ip} appears in the {list_name} list",
                        [e["ref"]],
                        src={"ip": e.get("src_ip")}, dst={"ip": e.get("dst_ip")},
                        mitre=[{"id": "T1071", "name": "Application Layer Protocol",
                                "observed": False,
                                "basis": "local indicator list match"}],
                        window={"start": e.get("ts"), "end": e.get("ts")},
                        steps=[f"Verify why {ip} is on the {list_name} list",
                               "Check historical traffic to the same peer",
                               "Do not block the red-team host without approval"],
                    ))
    return out


# ------------------------------------------------------------------ assets ---
def _load_labels(path: Path) -> dict:
    labels = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            key, _, label = line.partition(":")
            labels[key.strip()] = label.strip()
    except OSError:
        pass
    return labels


def build_assets(events, labels: dict | None = None) -> list[dict]:
    labels = labels or {}
    assets = {}
    def note(ip, ts, port=None, proto=None, alerted=False, hostname=None):
        if not ip:
            return
        asset = assets.setdefault(ip, {"ip": ip, "internal": is_internal(ip),
                                       "hostnames": set(), "ports": set(),
                                       "protocols": set(), "first_seen": ts,
                                       "last_seen": ts, "alerts": 0})
        if ts and (not asset["first_seen"] or ts < asset["first_seen"]):
            asset["first_seen"] = ts
        if ts and (not asset["last_seen"] or ts > asset["last_seen"]):
            asset["last_seen"] = ts
        if port:
            asset["ports"].add(int(port))
        if proto:
            asset["protocols"].add(str(proto))
        if hostname:
            asset["hostnames"].add(str(hostname))
        if alerted:
            asset["alerts"] += 1
    for e in events:
        alerted = e.get("kind") == "alert"
        note(e.get("src_ip"), e.get("ts"), e.get("src_port"), e.get("proto"), alerted)
        note(e.get("dst_ip"), e.get("ts"), e.get("dst_port"), e.get("proto"), alerted)
    rows = []
    for ip, asset in assets.items():
        label = labels.get(ip, "")
        rows.append({
            "schema": "aegis.asset.v1",
            "ip": ip,
            "internal": asset["internal"],
            "hostnames": sorted(asset["hostnames"]),
            "ports": sorted(asset["ports"]),
            "protocols": sorted(asset["protocols"]),
            "first_seen": asset["first_seen"],
            "last_seen": asset["last_seen"],
            "alerts": asset["alerts"],
            "role": label or None,
            "protected": ip in labels,
        })
    return sorted(rows, key=lambda r: (-r["alerts"], r["ip"]))


# -------------------------------------------------------------------- run ----
def load_iocs(ioc_dir: Path | None) -> dict:
    if not ioc_dir or not ioc_dir.is_dir():
        return {}
    wanted = {"malicious-ip": "malicious_ip", "tor-exit": "tor_exit",
              "malicious-domain": "malicious_domain"}
    out = {}
    for filename, name in wanted.items():
        path = ioc_dir / filename
        values = set()
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    values.add(line.split(":")[0].strip())
        except OSError:
            continue
        if values:
            out[name] = values
    return out


def read_ndjson(paths: list[Path]) -> tuple[list[dict], dict]:
    records, stats = [], {"files": 0, "lines": 0, "skipped": 0}
    for path in paths:
        stats["files"] += 1
        try:
            handle = path.open("r", encoding="utf-8", errors="replace")
        except OSError as exc:
            stats["skipped"] += 1
            stats[f"unreadable:{path}"] = str(exc)
            continue
        with handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                stats["lines"] += 1
                try:
                    records.append(json.loads(line))
                except ValueError:
                    stats["skipped"] += 1
    return records, stats


def run(records: list[dict], iocs: dict | None = None, labels: dict | None = None) -> dict:
    events = [e for e in (normalize(r) for r in records) if e]
    iocs = iocs or {}
    detections = []
    detections += detect_port_scan(events)
    detections += detect_auth_burst(events)
    detections += detect_beaconing(events)
    detections += detect_dns_anomaly(events)
    detections += detect_exfil(events)
    detections += detect_lateral(events)
    detections += detect_ioc(events, iocs)
    return {
        "schema": "aegis.netreport.v1",
        "engine": ENGINE,
        "events": len(events),
        "by_origin": dict(Counter(e["origin"] for e in events)),
        "detections": sorted(detections, key=lambda d: (
            {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}[d["severity"]], -d["count"])),
        "assets": build_assets(events, labels),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="AegisSOC network detection engine")
    parser.add_argument("--input", action="append", type=Path,
                        help="NDJSON file (repeatable); default triage-data/feed.jsonl")
    parser.add_argument("--ioc-dir", type=Path, default=FORWARDER_ROOT / "conf" / "lists")
    parser.add_argument("--assets", action="store_true", help="print the asset inventory")
    parser.add_argument("--json", action="store_true", help="machine-readable summary")
    parser.add_argument("--out", type=Path, help="write full report JSON here")
    args = parser.parse_args(argv)

    paths = args.input or [FORWARDER_ROOT / "triage-data" / "feed.jsonl"]
    records, stats = read_ndjson(paths)
    report = run(records, load_iocs(args.ioc_dir),
                 _load_labels(args.ioc_dir / "critical-assets") if args.ioc_dir else {})
    report["input"] = {"paths": [str(p) for p in paths], **stats}

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                            encoding="utf-8")

    if args.json:
        print(json.dumps({k: report[k] for k in ("events", "by_origin", "detections")},
                         ensure_ascii=False, indent=2))
        return 0

    print(f"input: {stats['files']} file(s), {stats['lines']} lines, "
          f"{stats['skipped']} skipped")
    print(f"network events: {report['events']}  origins: {report['by_origin']}")
    print(f"detections: {len(report['detections'])}")
    for det in report["detections"]:
        print(f"  [{det['severity']:<6}] {det['name']} — {det['summary']} "
              f"(confidence {det['confidence']}, {len(det['evidence'])} refs)")
    if args.assets:
        print(f"assets: {len(report['assets'])}")
        for asset in report["assets"][:25]:
            print(f"  {asset['ip']:<16} internal={asset['internal']!s:<5} "
                  f"alerts={asset['alerts']:<4} ports={asset['ports'][:8]} "
                  f"role={asset['role'] or '-'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
