# Public Edition Scope

This document records exactly what was copied into the public tree, what was
left out, and how the copy was sanitized. It exists so the edition cannot be
mistaken for the full private platform.

- **Original:** `wazuh-siem-hardening/` (private lab, left untouched)
- **Public copy:** `AegisSOC-Public/`
- **Method:** selective copy, then a one-way sanitization pass over the public
  copy only. The original was never edited in place.

## What was included

| Path | Contents | Why |
|---|---|---|
| `engines/*.py` | 14 stdlib-only engines | The portable core: schema, detection, correlation, dedupe, AI, SOAR, TI/API clients, audit |
| `rules/*.xml` | 18 files, 323 rules | The detection content, statically verifiable |
| `decoders/*.xml` | 2 files, 9 decoders | Required to understand the custom log formats |
| `integrations/custom-aegis.py` | Alert forwarder | Documents the Wazuh → Aegis record path |
| `tools/aegis-follow.py` | Alert tailer | Small, safe companion to the forwarder |
| `dashboard_v2/` | Service, UI, integrity, launcher, README | Local dashboard source and its tests |
| `conf/lists/` | Sanitized CDB examples | Rules/engines reference these by name; required for tests |
| `tests/` | 20 test modules, 10 detection fixtures, `logtest-cases.txt` | Offline evidence and reproducible detection cases |
| `dashboard_v2/tests/` | 4 test modules | Offline V2/AI/provenance evidence |
| `docs/`, `README.md`, `SECURITY.md`, `examples/` | New public documentation | Required for a responsible public edition |

Counts in the reviewed tree: **111 files** (including this documentation),
about 26k lines of Python.

## Documented project inventory vs shipped source

The project's documented detection inventory is larger than the public XML tree:

| Source | Documented count | Included in this edition |
|---|---:|---|
| Wazuh built-in | 4,502 | No — upstream Wazuh content |
| SOCFortress | 2,245 | No — community content |
| Custom AegisSOC | 332 | Partial — 323 rules in 18 public XML files |
| **Documented total** | **7,079** | 323 public XML rules |

The difference between the **332** documented custom inventory and the **323**
public XML rules is nine rules. It is not reconciled. The six DVWA rules in
`1000500-dvwa-rules.xml` are a known part of the documented inventory that is
absent from this tree, but they are not assumed to explain all nine differences.

The following project-scope components are documented but not included as
deployable source in this edition:

| Component | Public Edition treatment |
|---|---|
| Apache and DVWA | No deployment configuration or instance |
| Custom Python WAF | Design scope only; no module, not inline |
| Nessus vulnerability assessment | No scanner configuration, credentials, or results |
| Shuffle SOAR email-security workflow | No instance, workflow export, or execution evidence |
| Suricata engine and ruleset | No engine or `eve.json` pipeline; custom Wazuh rules only |
| Zeek engine and scripts | No engine or log pipeline; custom Wazuh rules only |
| Built-in Suricata rules (`0475-suricata_rules.xml`) | Not copied; upstream Wazuh content |
| Built-in Zeek rules (`0635-owlh-zeek_rules.xml`) | Not copied; upstream Wazuh content |
| DVWA rules (`1000500-dvwa-rules.xml`) | Not copied; documented inventory only |
| nftables firewall daemon | Client adapter only; daemon excluded |

## What was excluded

### Secrets and identity material

| Item | Reason |
|---|---|
| `conf/vars.env` | Real secrets/configuration; replaced by `examples/aegis.env.example` |
| `dashboard_v2/credentials.json` | Real PBKDF2 verifiers and roles; replaced by an example |
| Any `.env`, API keys, tokens, private keys, certificates, auth DBs | Not copied; `.gitignore` blocks them |
| Original `.git` history | Not copied; avoids leaking deleted history and machine identity |

### Runtime and sensitive data

| Item | Size / reason |
|---|---|
| `backups/` | ~963 MB of lab backups |
| `triage-data/` | ~735 MB of real SOC events, labels, decisions, incidents |
| `logs/`, `evidence/`, `FINAL_DELIVERY/` | Real logs, screenshots, evidence packs, presentation data |
| `dashboard_v2/server*.log` | Runtime logs |
| `tests/e2e/`, `tests/simulate/` | Screenshots, Playwright environment, attack simulation |
| Any `.jsonl`, `.db`, `.offset`, `.log` runtime output | Personal/operational data |

### Operational and deployment automation

| Item | Reason |
|---|---|
| `scripts/` | 30 install/hardening/rollback scripts; powerful, host-specific, needs separate review |
| `agents/` | Enrollment packages and agent material |
| `active-response/` | Containment automation; excluded to avoid shipping dangerous defaults |
| `tools/` except `aegis-follow.py` | Triage host tooling, metrics, reports, lab simulator, patch scripts |
| Firewall-control daemon | Not in the original tree at all; the client is shipped, the daemon is not |

### Tests excluded

These depend on excluded tooling or private data:

- `test-aegis-metrics.py`
- `test_dashboard_ingest_visibility.py`
- `test_ingest_durability.py`
- `test_opencode_launcher.py`
- `test_run_from_windows_ssh_auth.py`
- `test_soc_integration.py`
- `dashboard_v2/tests/test_p3_ai_investigation_quality.py` — fails identically
  in the original private tree, so shipping it would misrepresent the state

`tests/test_rule_integrity.py` skips its `scripts/99-verify.sh` check when that
excluded script is absent.

## Sanitization applied to the public copy

Only the public copy was changed. Replacements were mechanical and selected to
keep tests and logic valid.

### IP addresses

| Original range | Public placeholder | Standard |
|---|---|---|
| Lab `192.168.x.x` /24 | `192.0.2.0/24` | RFC 5737 TEST-NET-1 |
| Lab private `/8` examples | `198.51.100.0/24` | RFC 5737 TEST-NET-2 |
| Other private examples | `203.0.113.0/24` | RFC 5737 TEST-NET-3 |

This includes configuration defaults, protected networks, fixtures, log cases,
and CDB examples. `192.0.2.0/24` is **not** a working internal network; set
`AEGIS_INTERNAL_NETS` and the protected/asset lists for your own environment.

**Documentation exception:** the README's laboratory table intentionally contains
the original private lab addresses because the project owner asked for the lab
environment to be recorded. That table is explicitly labelled as a private
educational laboratory configuration and is **not** a public deployment example.
No source file, configuration default, fixture, or example uses those addresses.
Do not copy them into a production configuration.

### Names and paths

| Original | Public |
|---|---|
| `Ubuntu-appache` | `web-server-01` |
| `DC01` | `ad-dc-01` |
| `Kali` | `red-team-host` |
| `REDTEAM\kali` | `EXAMPLE\redteam-user` |
| Lab-specific bind address | `127.0.0.1` default (`AEGIS_V2_BIND` override) |

### Why some paths remain

`/var/ossec`, `/etc/aegis`, `/var/lib/aegis`, `/run/aegis` are Wazuh/Aegis
conventions, not secrets. They are kept because changing them would break the
forwarder, decoder, and rule examples.

## What "reviewed" means here

The public tree was checked for:

- common credential formats and private-key headers,
- RFC 1918 addresses and lab hostnames outside the explicitly labelled README
  laboratory table,
- Windows user-profile absolute paths,
- runtime artefacts and backup directories,
- accidental inclusion of the excluded filenames.

The exact commands and results are in
[`VALIDATION_REPORT.md`](VALIDATION_REPORT.md). A pattern scan cannot prove that
no sensitive value exists in any form; see
[`SECURITY_REVIEW.md`](SECURITY_REVIEW.md) for the limits.

## Rules for using this scope document

- Do not describe this edition as the full platform.
- Do not copy excluded private material back into a public fork.
- Do not treat example IPs, hosts, users, or asset labels as real.
- If you find a missed sensitive value, report it per [`../SECURITY.md`](../SECURITY.md)
  instead of opening a public issue with the value.
