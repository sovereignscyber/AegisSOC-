# Validation Report — Public Edition

**Date:** 2026-12-04
**Tree:** `AegisSOC-Public/`
**Environment:** Windows, PowerShell, Python 3.13, stdlib `unittest`; no network,
no live Wazuh manager, no dependency installation.

## 1. Test suites

| Command (run from repository root) | Result |
|---|---|
| `python -m unittest discover -s tests -p "test*.py"` | **Ran 376 tests — OK (skipped=7)** |
| `python -m unittest discover -s dashboard_v2/tests -p "test_*.py"` | **Ran 247 tests — OK** |

Seven skips are intentional and documented in `tests/README.md`: live stores
absent (4), POSIX-only file modes on Windows (2), excluded `scripts/99-verify.sh`
(1). A skip is not a pass.

PowerShell can report a non-zero process exit because `unittest` writes to
stderr. The result lines above are authoritative.

## 2. Static structure checks

| Check | Result |
|---|---|
| Rule files parse as XML | 18/18 — no errors |
| Rule count | 323 `<rule>` elements |
| Duplicate rule IDs | **0** — 323 unique IDs |
| Decoder files parse as XML | 2/2 — no errors |
| Decoder count | 9 `<decoder>` elements (4 in `local_decoder.xml`, 5 in `aegis-dnsmasq.xml`) |
| JSON files parse | All valid (`release-manifest.json`, fixtures, examples) |
| MITRE / reference sanity | Covered by `tests/test_rule_integrity.py` (pass) |
| Logtest case index points at existing rules | Covered by `tests/test_rule_integrity.py` (pass) |
| Documented inventory (4,502 + 2,245 + 332 = 7,079) | Recorded from the owner-supplied snapshot; **not independently verifiable in this tree** |
| DVWA file (`1000500-dvwa-rules.xml`) | **Absent** from the public XML tree; six rules documented as project inventory only |
| Built-in Suricata/Zeek files (`0475`, `0635`) | **Absent** from the public tree; referenced as upstream Wazuh content |
| Built-in Zeek rule 66001 | **UNVERIFIED** — inferred from a partial observation |
| Zeek rule 101060 level | XML says 3; owner-supplied table says 2 — **unresolved discrepancy** |

The XML check wraps multi-root rule files in a synthetic root, matching how the
rule-integrity test parses them.

## 3. Sensitive-content scan

Patterns searched across all text files (including extensionless CDB lists):

| Pattern | Result |
|---|---|
| RFC 1918 addresses (`192.168.x.x`, `10.x.x.x`, `172.16–31.x.x`) | **0** in source, configuration, fixtures, and examples. **4 unique lab addresses** appear only in the README laboratory table, explicitly labelled lab-only. |
| Private-key headers | **0** |
| Known token formats (OpenAI, Gemini, GitHub, Slack) | **0** |
| Hardcoded `password` / `secret` / `token` / `api_key` assignments | **0** (environment lookups and documented test sentinels only) |
| Real email addresses | **0** (only `example.com` / `example.test` / `example.net`) |
| Windows user-profile absolute paths | **0** |
| Forbidden filenames (`credentials.json`, `conf/vars.env`, `.env`, `*.pem`, `*.key`, `*.db`, `*.jsonl`, `*.log`, `*.bak`, `server.err`) | **0** (the fixture `tests/fixtures/detection/icmp-flood.log` is intentionally allowed and contains only synthetic lines) |

After the scan, generated `__pycache__`/`.pyc` artifacts from the test runs were
removed. A re-scan showed zero findings.

## 4. Documentation checks

| Check | Result |
|---|---|
| Relative Markdown links resolve | All resolve after the README rewrite |
| JSON examples parse | All parse |
| Mermaid blocks | Three `flowchart` diagrams in the README plus two in `ARCHITECTURE.md`; reviewed for node/edge syntax and balanced fences |
| Scope/status claims match test evidence | Reviewed; historical claims are labelled “reported” and live claims are not asserted |
| Rule tables match the shipped XML | Custom Suricata, Zeek, ICMP, and threat-intel IDs/levels checked against the XML; one level discrepancy at 101060 and one unverified built-in ID (66001) are recorded |
| 332 vs 323 distinction present | Yes — README, architecture, status, scope, and this report |
| DVWA rules labelled as documented inventory | Yes — file is absent from the public XML tree |
| Lab IP table labelled lab-only | Yes — README warning plus scope/security notes |
| License warning present | `LICENSE_SELECTION_REQUIRED.md` plus README/SECURITY notices |
| Security disclosure path present | `SECURITY.md` |

Mermaid was checked by inspection, not by rendering it in a browser in this
validation. The README says so explicitly. If your host renders it differently,
fix the diagram rather than the claim.

## 5. Original project integrity

All write operations in this task targeted the public copy directory only.
No file in the original private project directory was created, edited,
deleted, renamed, or moved by the public-edition work.

**Limitation:** the original directory has a Git repository with **no commits**
(`master` has no commits), so a before/after commit diff cannot be produced.
The statement above is based on the operations performed, not on a historical
hash baseline. If you need cryptographic proof, take a hash manifest of the
original now and compare it before any future work.

## 6. Sanitization spot checks

| Check | Result |
|---|---|
| Public tree contains lab hostnames (`Ubuntu-appache`, `DC01`, `Kali`, `REDTEAM`) | No in source, tests, or fixtures; the names appear only in the replacement table in `PUBLIC_EDITION_SCOPE.md` |
| Public tree contains non-documentation private IPs | No — only the labelled README lab table |
| Dashboard default bind | `127.0.0.1` (`AEGIS_V2_BIND` override) |
| SOAR/netdetect internal-network default | `192.0.2.0/24` with a comment/override |
| Example credentials | Placeholder only; no working hash |
| Excluded directories | Absent (`backups/`, `triage-data/`, `logs/`, `evidence/`, `scripts/`, `active-response/`, `agents/`, `FINAL_DELIVERY/`) |

## 7. What this validation does not prove

- No live Wazuh manager, agent, network sensor, or browser was used.
- No external AI or TI provider was called.
- No response action was executed.
- No penetration test, fuzzing campaign, or dependency audit was performed.
- A pattern scan cannot prove the absence of every possible sensitive value.
- The 323-rule deployment and selected `wazuh-logtest` results are historical
  reports, not reproduced here.
- The 332 documented custom-rule inventory and the 7,079 total inventory are not
  independently verifiable from this tree.
- The six DVWA rules are documented but their source file is absent.
- Built-in Zeek rule 66001 is unverified.
- No live Apache/DVWA, Nessus, Shuffle, Suricata, Zeek, or nftables action was
  executed.

## 8. Reproduce

```bash
python -m unittest discover -s tests -p "test*.py"
python -m unittest discover -s dashboard_v2/tests -p "test_*.py"
```

For the source scans, re-run the checks described in
[`SECURITY_REVIEW.md`](SECURITY_REVIEW.md) or use your own secret scanner. If you
add a scanner, run it before every public push and after any rebase or history
rewrite.
