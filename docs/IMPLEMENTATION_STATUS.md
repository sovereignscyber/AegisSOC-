# Implementation Status

**As of:** 2026-12-04 (public-edition validation)
**Verdict:** evaluation source, **G0 NO-GO**, not production-ready.

This document distinguishes what the code does from what was only configured,
what was tested offline, what is partial, and what the original project planned.
It does not repeat marketing claims from the private lab.

## Status legend

| Label | Meaning |
|---|---|
| **Implemented** | Source exists and is exercised by the shipped tests |
| **Tested offline** | Passed unit/contract tests on this tree; no live system involved |
| **Configured** | XML/CDB/example config exists but was not deployed or fired here |
| **Reported** | Claimed in the original project's history; no transcript in this tree |
| **Partial** | Some code paths exist; the live path is unproven or incomplete |
| **Planned** | Designed/documented only |
| **Excluded** | Intentionally absent from the public edition |

## Detection inventory snapshot

| Source | Rules | State in this edition |
|---|---:|---|
| Wazuh built-in | 4,502 | Upstream content; not shipped here |
| SOCFortress | 2,245 | Community content; not shipped here |
| Custom AegisSOC | 332 | Documented project inventory |
| **Documented total** | **7,079** | Inventory snapshot, not proof of active rules |

The current Public Edition XML tree contains **18 rule files with 323 rules**.
The custom figure and the shipped figure are intentionally different:

- **332** — documented project inventory for custom AegisSOC rules.
- **323** — current Public Edition XML inventory.

The nine-rule difference is **not reconciled**. The six DVWA rules documented in
`1000500-dvwa-rules.xml` are one known part of the documented inventory that is
absent from this tree, but they are not assumed to explain all nine differences.
No claim is made that the discrepancy has been resolved.

Other inventory qualifications:

- Built-in Suricata rules 86600–86604 (`0475-suricata_rules.xml`) and built-in
  Zeek rules 66001–66004 (`0635-owlh-zeek_rules.xml`) are upstream Wazuh content.
  They are not shipped here and are not part of the 332 custom count.
- Rule 66001 is **UNVERIFIED**; it was inferred from a partial observation of the
  upstream file and must be checked against the XML.
- The owner-supplied inventory lists rule 101060 at level 2, while the current
  `rules/101000-zeek.xml` sets level 3. The XML value governs the public tree;
  the discrepancy is unresolved.
- Threat-intelligence rules 100920–100922 live in `101000-zeek.xml`, not
  `100900-threat-intel.xml`. They must not be counted twice.

## Reproducible test evidence

Environment: Windows, Python 3.13, stdlib `unittest`. No network calls, no guest,
no live provider, no dependency installation.

| Command | Result |
|---|---|
| `python -m unittest discover -s tests -p "test*.py"` | **Ran 376 tests — OK (skipped=7)** |
| `python -m unittest discover -s dashboard_v2/tests -p "test_*.py"` | **Ran 247 tests — OK** |

Detached PowerShell may show a non-zero exit code because `unittest` writes to
stderr; the authoritative lines are `Ran …` and `OK`. The seven skips are
intentional:

- live `triage-data` store absent (4 tests),
- POSIX-only file-mode checks on Windows (2 tests),
- `scripts/99-verify.sh` absent from this edition (1 test).

`dashboard_v2/tests/test_p3_ai_investigation_quality.py` is **not shipped**: it
fails identically in the original private tree (`envelope unexpectedly None`).
Shipping a known-red test would misrepresent the state.

## Component status

### Detection and data path

| Piece | State | Evidence / limit |
|---|---|---|
| `aegis.event.v1` normalizer | Implemented, tested offline | `engines/event_schema.py`; source identity, UTC normalization, quarantine reasons, oversized input |
| Network normalization/detection | Implemented, tested offline | `engines/netdetect.py`; Suricata/Zeek/Wazuh inputs; asset inventory; explainable findings |
| Cross-source correlation | Implemented, tested offline | `engines/correlation.py`; consumes detection/event fields, not raw logs |
| Consumer-side dedupe | Implemented, tested offline | `engines/event_dedup.py`; preserves conflicting facts instead of dropping them |
| Store audit | Implemented, tested offline | `engines/store_audit.py`; non-zero exit on hard invariant failure |
| Windows/web telemetry depth | **Partial** | Fixtures are Wazuh alert records; the underlying vendor decoders are not proven here |
| Live feed/store invariants | **Not run** | Requires `triage-data`; tests skip cleanly without it |

### Rules and decoders

| Piece | State | Evidence / limit |
|---|---|---|
| 18 rule files, 323 rules | Configured, tested offline | Parseable XML, unique IDs, MITRE/reference sanity, test-case index (`tests/test_rule_integrity.py`) |
| 2 decoder files, 9 decoders | Configured, tested offline | Same static integrity checks |
| Project inventory: 4,502 built-in + 2,245 SOCFortress + 332 custom = 7,079 | **Documented snapshot** | Owner-supplied inventory; not proof that every rule is loaded or active |
| DVWA rules 888800–888805 (`1000500-dvwa-rules.xml`) | **Documented, not shipped** | File absent from the public XML tree; part of the 332 inventory, not the 323 count |
| Built-in Suricata 86600–86604 and Zeek 66001–66004 | **Upstream, not shipped** | Built-in Wazuh content; rule 66001 unverified |
| 323 rules deployed to a Wazuh manager on 2026-11-23 | **Reported only** | No manager transcript in this tree; not re-verified |
| Selected rules fired with `wazuh-logtest` | **Reported only** | Manual cases exist in `tests/logtest-cases.txt`; you must run them |
| All rules firing on live attack traffic | **Not proven** | No live guest, traffic generator, or SOC console was used |

### Project-scope components

| Component | State | Evidence / limit |
|---|---|---|
| Wazuh SIEM and endpoint monitoring | **Partial** | Rules, decoders, forwarder, tailer, and read-only API client shipped; manager/agent deployment excluded; no live manager in this validation |
| Suricata IDS/IPS | **Partial** | Custom Wazuh correlation rules shipped; Suricata engine, ruleset, and inline IPS configuration excluded; no live IDS/IPS validation |
| Zeek network security monitoring | **Partial** | Custom Wazuh rule mappings shipped; Zeek deployment and log pipeline excluded; no live Zeek feed |
| Apache and DVWA | **Documented / excluded** | No Apache or DVWA deployment in the public tree; no live web-target test |
| Custom Python WAF | **Planned / excluded** | Dormant, out-of-path design only; no WAF module shipped |
| VirusTotal | **Implemented, offline** | Read-only client and enrichment path; no live key or call in this validation |
| AlienVault OTX | **Implemented, offline** | Enrichment code in `custom-aegis.py`; no live key or call |
| Gemini API | **Implemented, not live-tested** | Provider client and validation gate; live calls require explicit authorization and were not executed |
| SOC chatbot | **Implemented, tested offline** | Grounded retrieval and evidence-only fallback; live provider mode not exercised |
| Nessus vulnerability assessment | **Documented / excluded** | No scanner configuration, credentials, results, or live assessment |
| Shuffle SOAR email workflow | **Documented / excluded** | No Shuffle instance, workflow export, or execution evidence; custom Python SOAR is the shipped path |
| Python nftables firewall controller | **Partial** | Client adapter shipped; daemon and production policy excluded; fail-closed tests only |
| Dashboard V2 | **Implemented, tested offline** | 247 tests pass on this tree; no live browser/Playwright evidence for this exact tree |

### AI analysis

| Piece | State | Evidence / limit |
|---|---|---|
| `aegis.ai.v1` contract | Implemented, tested offline | Closed enums, probability/timestamp checks, unknown-key rejection |
| Provider clients | Implemented, tested offline | Explicit selection; HTTPS + certificate verification; no redirects/proxies; loopback-only local base for OpenCode |
| Incident analysis and gate | Implemented, tested offline | Bounded context, strict reply validation, deterministic fallback on failure/timeout/invalid evidence |
| Immutable analysis store/audit | Implemented, tested offline | Hash-chained records; verification tests |
| Live external provider call | **Not authorized / not tested** | Opt-in only; the public edition ships no keys |
| Local offline chat | Implemented, tested offline | Deterministic, English-only; grounded in allowlisted stores |

### SOAR and response

| Piece | State | Evidence / limit |
|---|---|---|
| Playbook/incident/action lifecycle | Implemented, tested offline | 11-state contract; approval bound to action + target + params; TTL; rate limit; audit chain |
| Protected targets | Implemented, tested offline | Loopback + configured protected networks refused before execution |
| Execution adapter | Implemented, tested offline | `engines/aegis_fwctl.py`: local socket, structured JSON, no shell, read-back, fails closed |
| Firewall-control daemon | **Excluded** | Not shipped; without it execution fails closed |
| Production response execution | **Not enabled** | Default read-only/dry-run; enabling it requires independent review and authorization |

### Dashboard V2

| Piece | State | Evidence / limit |
|---|---|---|
| Local HTTP service | Implemented, tested offline | Stdlib only; default `127.0.0.1:8100`; loopback bind; `AEGIS_V2_BIND` override |
| Auth / session / CSRF | Implemented, tested offline | PBKDF2 verifiers, per-session CSRF token, body cap |
| Data views / health / integrity | Implemented, tested offline | Bounded tail reads; source hash manifest; no store rewrites |
| Legacy `:8099` dashboard | **Excluded / untouched** | Not shipped, never contacted or modified by V2 |
| Live browser/Playwright evidence | **Reported historically** | Not reproduced in the public validation; see the historical note in `dashboard_v2/README.md` |

### Deployment and operations

| Piece | State |
|---|---|
| Hardening/install/rollback scripts | **Excluded** (audit scope) |
| Agent enrollment packages | **Excluded** |
| Active-response / containment automation | **Excluded** |
| Attack simulation and evidence packs | **Excluded** |
| Backups, logs, triage stores, databases | **Excluded** |
| Real credentials, keys, certificates | **Excluded** |

## Gate status

| Gate | State | Why |
|---|---|---|
| G0 baseline (original project) | **NO-GO** | 10 of 14 checks lacked evidence in the original project |
| Offline regression suite | PASS on this tree | 376 + 247 tests |
| Live deployment verification | NOT RUN | No manager, network, or agent access in this validation |
| Production readiness | **NO** | No live evidence, no operational runbooks shipped, no license |

## Known gaps that matter most

1. **No live proof.** Offline tests do not prove that rules fire, decoders match,
   or the dashboard behaves correctly against a real Wazuh manager.
2. **No deployment automation.** The public edition omits the scripts that made
   the lab reproducible, by design.
3. **No executor daemon.** SOAR can record decisions and fail closed; it cannot
   safely act until you build and review the daemon side.
4. **AI is advisory and opt-in.** It must not be treated as an autonomous
   analyst or a source of truth.
5. **Historical deployment claims are unverified.** Treat "323 rules deployed"
   as a report until you reproduce it.
6. **The rule inventory is unresolved.** The documented custom inventory says
   332; the public XML tree contains 323. The nine-rule difference is not
   reconciled, and the DVWA file is absent.
7. **Some built-in IDs are unverified.** Rule 66001 is inferred, not confirmed.
8. **No license.** Reuse is not granted.

## What would change the status

- A reconciled 332/323 rule inventory, including a decision on
  `1000500-dvwa-rules.xml`.
- Verification of built-in rule 66001 and the upstream Suricata/Zeek IDs.
- `wazuh-logtest` output for the shipped cases and a live rule-firing sample.
- A reviewed deployment guide and a live lab run with transcripts.
- Browser/E2E evidence regenerated for this exact tree.
- A response-executor design review if mutating actions are ever enabled.
- Owner/contributor approval and a concrete license.
