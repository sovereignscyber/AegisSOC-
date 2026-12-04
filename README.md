🎬 AegisSOC Project Demo

> **Want to see AegisSOC in action?**
>
> Watch our project demonstration to explore the platform, its security monitoring capabilities, AI-powered alert analysis, and integrated SOC architecture.
>
> 🚀 **(https://sovereignscyber.github.io/AegisSOC-/AegisSOC-Demo-Compressed.mp4)**


---

## 🗺️ AegisSOC Cybersecurity Roadmap

Our project roadmap illustrates the development journey, core security components, implementation phases, and the overall architecture of AegisSOC.

<p align="center">
  <img
    src="docs/AegisSOC%20Cybersecurity%20Roadmap%20Infographic.png"
    alt="AegisSOC Cybersecurity Roadmap Infographic"
    width="100%"
  />
</p>

---


# AegisSOC — Public Edition

A source-only, documentation-first edition of a Wazuh-based Security Operations
Center (SOC) platform. The project combines SIEM, network security monitoring,
detection engineering, threat-intelligence enrichment, bounded AI assistance,
SOAR-style decision support, and a local analyst dashboard.

> **Status: evaluation / non-production.**
> The original project's baseline gate **G0 remains NO-GO**. Nothing in this
> repository is a production deployment, a managed service, a certified security
> product, or a validated end-to-end SOC. The Public Edition contains source code
> and documentation, not the private lab's deployment automation, credentials,
> runtime data, or machine configuration.
>
> **License: none granted yet.** Reuse is not permitted until the owner and
> contributors approve a license. See
> [`LICENSE_SELECTION_REQUIRED.md`](LICENSE_SELECTION_REQUIRED.md).
>
> **Live validation is not claimed.** Offline tests pass on this tree, but no
> live Wazuh manager, Suricata/Zeek sensor, Apache/DVWA target, Nessus scanner,
> Shuffle workflow, external AI provider, or production firewall was exercised
> during the Public Edition validation. Historical lab results are labelled as
> reported, not reproduced.

## Table of Contents

- [Overview](#overview)
- [The Problem](#the-problem)
- [Our Solution](#our-solution)
- [Architecture](#architecture)
- [Core Components](#core-components)
- [Dashboard V2](#dashboard-v2)
- [Detection Engineering](#detection-engineering)
- [Technology Stack](#technology-stack)
- [Security Operations Workflow](#security-operations-workflow)
- [Laboratory Environment](#laboratory-environment)
- [Project Scope & Implementation Notes](#project-scope--implementation-notes)
- [Future Development](#future-development)
- [Project Information](#project-information)
- [Documentation Map](#documentation-map)
- [Contributing and Security Disclosure](#contributing-and-security-disclosure)
- [Disclaimer](#disclaimer)

## Overview

AegisSOC is an educational SOC engineering project built around Wazuh. It was
designed for a small, resource-constrained laboratory: one Ubuntu SIEM virtual
machine, a Windows analyst host, a web application target, and a Windows Server
endpoint. The goal was not to rebuild a commercial SOC platform. The goal was to
show how open-source telemetry, detection content, triage tooling, and guarded
response decisions can be composed into one explainable workflow.

The platform covers:

- **SIEM and endpoint monitoring** with Wazuh agents, decoders, rules, file
  integrity monitoring, and alert forwarding.
- **Network security monitoring** with Suricata IDS/IPS telemetry and Zeek
  connection, DNS, HTTP, TLS, file, notice, and SSH records.
- **Detection engineering** with built-in Wazuh rules, SOCFortress content, and
  custom AegisSOC rules for Linux, Windows, web, malware, threat intelligence,
  network, DNS, Active Directory, persistence, TPM, ICMP, and correlation.
- **Web application testing** with Apache and Damn Vulnerable Web Application
  (DVWA), plus custom detection rules for common DVWA attack classes.
- **Threat-intelligence enrichment** with VirusTotal and AlienVault OTX, plus
  local CDB lists for malicious IPs, domains, hashes, Tor exits, and scanners.
- **AI-assisted analysis** with a Gemini API provider and a grounded SOC chatbot.
- **SOAR-style decision support** with a custom Python engine, human approval
  binding, dry-run defaults, and a fail-closed nftables firewall-controller
  adapter.
- **Vulnerability assessment** with Nessus as a documented project component.
- **Email-security workflow automation** with Shuffle as a documented project
  component.
- **Dashboard V2**, a localhost-only Python dashboard for triage, investigation,
  chat, health, and integrity status.

This Public Edition is deliberately narrower than the project scope. It ships the
portable detection content, Python engines, dashboard source, examples, tests,
and documentation. It does **not** ship the lab's installation scripts, agent
packages, active-response configuration, firewall daemon, Apache/DVWA
deployment, Nessus configuration, Shuffle workflows, credentials, live stores,
or production configuration.

### Quick start (offline tests only)

Requirements: Python 3.10+ (tested on Python 3.13), standard library only. No
`pip install` is required.

```bash
# Engine/detection suite
python -m unittest discover -s tests -p "test*.py"

# Dashboard V2 suite
python -m unittest discover -s dashboard_v2/tests -p "test_*.py"
```

Detached PowerShell may report a non-zero exit code because `unittest` writes
progress to stderr; read the `Ran … / OK` lines. See
[`tests/README.md`](tests/README.md) for what is and is not covered.

## The Problem

A small SOC lab can generate a large amount of telemetry without producing a
usable investigation workflow. The project addressed several concrete problems:

1. **Wazuh alerts are fragmented.** Endpoint, authentication, file-integrity,
   web, and Windows events arrive as separate alerts. An analyst still has to
   decide which alerts belong to one incident.
2. **Network telemetry is disconnected from endpoint telemetry.** Suricata and
   Zeek provide valuable network context, but their events are not automatically
   correlated with host activity, threat intelligence, or an incident record.
3. **Detection content is uneven.** A stock ruleset is broad but generic.
   Community content adds coverage but can duplicate IDs, overlap logic, or
   create unclear ownership. Custom rules need inventory control and integrity
   checks.
4. **Threat intelligence is easy to add and hard to govern.** IP, domain, and
   hash feeds can enrich alerts, but stale data, false attribution, and
   double-counting are real risks. A reputation hit is not proof of compromise.
5. **AI can mislead if it is unbounded.** A language model can invent evidence,
   cite events that do not exist, or recommend an unsafe action. It needs a strict
   output contract, evidence checks, and a deterministic fallback.
6. **Response automation is dangerous without policy.** Blocking an IP or
   isolating a host requires authorization, target validation, approval binding,
   auditability, and a fail-closed execution path.
7. **Documentation drifts from reality.** A rule count, a deployment claim, or a
   "tested" label can become inaccurate after the lab changes. The Public Edition
   therefore separates project scope, shipped source, offline evidence, live
   evidence, and planned work.
8. **The lab is resource-constrained.** The original design target was one SIEM
   VM with 4 vCPU and 4 GB RAM. Not every component fits at full rate at the same
   time; the architecture uses staged activation and bounded processing rather
   than pretending otherwise.

## Our Solution

AegisSOC uses a layered, evidence-oriented design:

- **Wazuh remains the SIEM of record.** It decodes and correlates endpoint and
  log telemetry, stores alerts, and exposes a read-only API for status and alert
  retrieval.
- **Suricata and Zeek provide network visibility.** Their events are mapped into
  Wazuh rules and into Python normalization/detection engines. The Public Edition
  includes the detection content, not the sensor deployment.
- **Custom rules are organized by domain and ID range.** Rule files cover SSH,
  FIM, audit/privilege escalation, web, malware, Suricata/firewall, Windows,
  self-defence, threat intelligence, Zeek, Active Directory, persistence, DNS,
  TPM/trust, correlation, asset defence, ICMP, and remote execution.
- **Decoders translate custom log formats.** The shipped decoders cover nftables
  drop/forward logs, sudo command logging, and dnsmasq queries, blocked answers,
  replies, and cached responses.
- **Python engines normalize and correlate.** The public source turns raw alerts
  into bounded events, detections, and incidents with evidence references rather
  than opaque scores.
- **Threat intelligence is read-only and advisory.** VirusTotal and AlienVault
  OTX enrich indicators that already appear in an alert. The project does not
  upload files or treat one provider's score as ground truth.
- **AI is advisory and opt-in.** The Gemini provider is selected explicitly,
  requires HTTPS and certificate verification, validates the reply against the
  input event, and falls back deterministically when the reply is invalid or the
  provider fails.
- **SOAR is a decision-support system, not an autonomous enforcement tool.** The
  default execution mode is read-only/dry-run. Mutating actions require human
  approval bound to action, target, and parameters. The shipped adapter fails
  closed when no authorized local socket exists.
- **Dashboard V2 is local and bounded.** It reads existing SOC stores, binds to
  loopback by default, uses PBKDF2 verifiers and CSRF tokens, and writes only
  under `triage-data/v2/`.
- **Validation is honest about its limits.** Offline tests prove contracts,
  parsing, and fail-closed behaviour. They do not prove live rule firing,
  decoder precedence, network coverage, or production readiness.

## Architecture

### Project-scope architecture

The documented project architecture places the SIEM, sensors, Python engines,
threat-intelligence clients, AI worker, firewall controller, and SOAR core on a
single Ubuntu SIEM VM, with a Windows analyst host running Dashboard V2 and a
separate Apache/DVWA web target. The lab also includes a Windows Server endpoint
and a Nessus scanner. This is a laboratory design, not a public deployment
template.

```mermaid
flowchart LR
  subgraph Lab["Private educational lab (documented scope, not shipped)"]
    WS["Windows host<br/>Dashboard V2"]
    SIEM["Ubuntu SIEM VM<br/>Wazuh manager / indexer / API"]
    WEB["Apache + DVWA<br/>web target"]
    WSRV["Windows Server<br/>monitored endpoint"]
    SURI["Suricata IDS/IPS"]
    ZEEK["Zeek NSM"]
    NESSUS["Nessus scanner"]
    SHUF["Shuffle SOAR<br/>email-security workflow"]
  end

  WS -->|"read-only API / dashboard"| SIEM
  WEB -->|"Wazuh agent"| SIEM
  WSRV -->|"Wazuh agent"| SIEM
  SURI -->|"eve.json"| SIEM
  ZEEK -->|"conn / dns / http / tls / files"| SIEM
  NESSUS -.->|"assessment results"| SIEM
  SHUF -.->|"email workflow"| SIEM

  SIEM --> PY["Python engines<br/>normalize / detect / correlate"]
  PY --> AI["AI worker<br/>advisory, opt-in"]
  PY --> SOAR["SOAR core<br/>approval + dry-run"]
  AI --> WS
  SOAR --> WS
```

> The diagram above is Mermaid source. It was syntax-reviewed, not rendered in a
> browser during the Public Edition validation. See
> [`docs/VALIDATION_REPORT.md`](docs/VALIDATION_REPORT.md).

### Public Edition runtime topology

The public tree contains the portable runtime pieces, not the lab deployment.

```mermaid
flowchart LR
  subgraph External["External / not shipped"]
    A1["Wazuh manager<br/>agents, decoders, alerts.json"]
    A2["Wazuh API"]
    A3["Suricata / Zeek<br/>sensor output"]
  end

  subgraph Public["Public Edition source"]
    F["tools/aegis-follow.py<br/>tailer"]
    C["integrations/custom-aegis.py<br/>enrichment + aegis.alert.v3"]
    S[("SOC JSONL stores<br/>triage-data/*.jsonl")]
    E["engines/<br/>normalize, detect, correlate"]
    AI["AI worker<br/>offline by default"]
    SOAR["SOAR core<br/>read-only / dry-run"]
    V["Dashboard V2<br/>127.0.0.1:8100"]
  end

  A1 --> F --> C --> S
  A3 -. "normalization" .-> E
  A2 -. "read-only status" .-> V
  S --> E
  S --> V
  E --> AI
  AI --> V
  SOAR --> V
  V -. "human approval" .-> SOAR
```

### Data flow

```mermaid
flowchart TD
  R["Raw log / alert"] --> N["Normalize<br/>aegis.event.v1"]
  N --> D["Detect<br/>aegis.detection.v1"]
  D --> K["Correlate<br/>aegis.incident.v1"]
  K --> Q{"AI authorized?"}
  Q -- "no (default)" --> O["Offline / evidence-only"]
  Q -- "yes, explicit" --> P["Provider call"]
  P --> G{"Reply valid and<br/>evidence grounded?"}
  G -- "no" --> F["Deterministic fallback"]
  G -- "yes" --> A["aegis.ai.v1 analysis"]
  O --> H["Human review"]
  F --> H
  A --> H
  H --> S{"Mutating action<br/>approved?"}
  S -- "no" --> L["Record decision only"]
  S -- "yes" --> X{"Authorized executor<br/>socket present?"}
  X -- "no" --> Z["Fail closed, record failure"]
  X -- "yes" --> E["Execute with target/TTL policy"]
  E --> V["Read back and verify"]
```

### Trust boundaries

| Boundary | Control |
|---|---|
| Network → dashboard | Loopback bind by default; Basic auth with PBKDF2 verifiers; per-session CSRF token; request body cap |
| Dashboard → stores | Read-only bounded tail reads; writes confined to `triage-data/v2/`; no arbitrary path input |
| AI provider → platform | Explicit opt-in; HTTPS with certificate verification; no redirects or proxy discovery; strict schema validation; evidence cross-check |
| AI → response | AI identities cannot approve or escalate; only an authenticated human role can |
| SOAR → infrastructure | Dry-run default; human approval bound to action, target, and parameters; protected networks; rate limit; TTL; audit chain; fail closed |
| Wazuh API / threat intelligence → platform | Read-only clients; credentials from environment; secrets never logged or returned |
| Repository → public | Source-only; credentials, runtime data, backups, and deployment automation excluded |

### Architecture limits

The public source does not provide:

- high availability, horizontal scaling, or a message bus;
- a hardened multi-tenant deployment or an internet-facing service;
- proof that every rule fires correctly on live traffic;
- proof that decoders match real vendor logs end to end;
- a guarantee that the AI provider is correct, available, or safe to enable;
- a production response executor;
- the lab's Apache/DVWA, Nessus, Shuffle, Suricata, or Zeek deployment
  configuration.

## Core Components

The table distinguishes the documented project scope from the source that is
actually present in this Public Edition. A component can be part of the project's
architecture without being included here.

| Component | Role in the project | Public Edition state | Validation state |
|---|---|---|---|
| **Wazuh SIEM and endpoint monitoring** | Central SIEM: agent telemetry, decoders, rules, alerts, API | Rules, decoders, forwarder, tailer, and a read-only API client are included. Manager installation, agent enrollment, `ossec.conf`, and live stores are excluded. | Offline static tests only; no live Wazuh manager was used for this edition's validation. |
| **Suricata IDS/IPS** | Network intrusion detection and IPS drop telemetry | Custom Wazuh correlation rules are included. Suricata itself, its ruleset, `eve.json` pipeline, and inline IPS configuration are excluded. | Offline rule integrity only; no live IDS/IPS validation. |
| **Zeek network security monitoring** | Connection, DNS, HTTP, TLS, file, notice, and SSH metadata | Custom Wazuh rule mappings are included. Zeek itself, its scripts, and its log pipeline are excluded. | Offline rule integrity only; no live Zeek feed validation. |
| **Apache and DVWA** | Web application target for detection testing | Not included. No Apache configuration, DVWA instance, or web deployment is shipped. | No live web-target validation in this edition. |
| **Custom Python WAF** | Designed as a dormant, out-of-path HTTP inspection component | Not included as a WAF module. The documented design is project scope only. | Not deployed, not inline, not live-validated. |
| **VirusTotal** | Read-only threat-intelligence lookup for observed indicators | A read-only VirusTotal API v3 client and forwarder enrichment path are included. | Offline tests only; no live provider call during Public Edition validation. |
| **AlienVault OTX** | Read-only threat-intelligence enrichment for observed indicators | OTX enrichment code exists in `integrations/custom-aegis.py`. | Offline/contract level only; no live OTX call or key in this edition. |
| **Gemini API** | External AI provider for bounded incident analysis and chat | Provider client and strict validation path are included. Keys and live authorization are excluded. | Live calls are opt-in and were not executed during Public Edition validation. |
| **SOC chatbot in Dashboard V2** | Grounded analyst assistant over allowlisted SOC stores | Included in `engines/soc_chatbot.py` and Dashboard V2. | Offline deterministic/evidence-only tests pass; live provider mode not exercised. |
| **Nessus vulnerability assessment** | Documented vulnerability-assessment component for the lab | Not included. No scanner configuration, credentials, or result export is shipped. | Not run in this edition; no live assessment evidence. |
| **Shuffle SOAR email-security workflow** | Documented workflow-automation component for email-security alert handling | Not included. No Shuffle instance, workflow export, or execution evidence is shipped. The project also documents a custom Python SOAR path. | Not deployed or live-validated in this edition. |
| **Custom Python nftables firewall controller** | Structured firewall-control adapter for approved SOAR actions | The client adapter `engines/aegis_fwctl.py` is included. The daemon side and production policy are excluded. | Offline fail-closed and contract tests; no live firewall action was executed. |
| **Dashboard V2** | Local SOC interface for triage, investigation, chat, health, and integrity | Included in `dashboard_v2/`. | 247 offline tests pass on this tree; no live browser/Playwright validation for this exact tree. |

## Dashboard V2

Dashboard V2 is an independent, additive, localhost-only SOC interface. It binds
to `127.0.0.1:8100` by default and never starts, configures, writes to, or
verifies the legacy `:8099` dashboard.

Key properties:

- **Standard library only.** The service and UI run on Python 3.10+ without a
  `pip install`.
- **Loopback by default.** `AEGIS_V2_BIND` is an explicit override; exposing the
  service to an untrusted network is outside the reviewed configuration.
- **PBKDF2 authentication.** Verifiers contain salt and hash, never a plaintext
  password. `AEGIS_V2_USERS` and the launcher's `credentials.json` path are
  supported.
- **Per-session CSRF token.** State-changing calls require the token from the
  most recent session/bootstrap call.
- **Bounded reads.** The dashboard reads bounded tails of existing JSONL stores
  and closes files; it does not rewrite or truncate them.
- **Integrity manifest.** The service compares startup and on-disk hashes and
  reports mismatches instead of silently trusting them.
- **Grounded chat.** The chatbot uses fixed read-only retrieval over allowlisted
  stores. It does not accept LLM-supplied SQL or shell. Answers are labelled
  `mode: ai` or `evidence-only`.
- **SOAR visibility, not authority.** The dashboard can show SOAR state and
  approval requirements; AI identities cannot approve or escalate.

Run the offline suite:

```bash
python -m unittest discover -s dashboard_v2/tests -p "test_*.py"
```

Launch (after creating local credentials from the example):

```powershell
powershell -ExecutionPolicy Bypass -File dashboard_v2\launch.ps1
```

Without `-AllowLiveProvider`, no external AI provider is authorized even if keys
are present. See [`dashboard_v2/README.md`](dashboard_v2/README.md) for the
launcher, recovery, and limitation details.

## Detection Engineering

Detection engineering is the strongest part of the public source. It is also the
area where the difference between a documented inventory and a live deployment
matters most.

### Design principles

- Every finding should be explainable: rule ID, severity, confidence, evidence
  references, and MITRE technique.
- MITRE mappings are marked `observed: true|false`; speculative technique
  attribution is not presented as an observation.
- Detection is not prevention. Suricata IDS output, Zeek metadata, and Wazuh
  alerts are evidence, not proof of a blocked attack.
- Rule IDs must be unique, levels must be valid, descriptions must exist, and
  references must resolve to a local rule or a documented stock Wazuh ID.
- Static integrity tests are not `wazuh-logtest`. They prove parseability and
  contract consistency, not live decoder precedence or rule firing.

### Documented detection inventory

The project's documented inventory snapshot is:

| Rule Source | Rule Count |
|---|---:|
| Wazuh Built-in | 4,502 |
| SOCFortress | 2,245 |
| Custom AegisSOC | 332 |
| **Total** | **7,079** |

These figures are the project's documented inventory snapshot. They do **not**
prove that every rule is currently loaded, active, or firing. A rule can exist in
an inventory while being absent from the current manager, shadowed by another
rule, disabled, or untested against live traffic.

### Current Public Edition XML inventory

The Public Edition currently contains **18 rule files with 323 `<rule>`
elements**. Every rule ID in that set is unique.

| Rule file | Rules |
|---|---:|
| `rules/100100-ssh-auth.xml` | 8 |
| `rules/100200-fim.xml` | 17 |
| `rules/100300-audit-privesc.xml` | 23 |
| `rules/100400-web.xml` | 14 |
| `rules/100500-malware.xml` | 11 |
| `rules/100600-suricata-firewall.xml` | 17 |
| `rules/100700-windows-sysmon.xml` | 18 |
| `rules/100800-selfdefense.xml` | 10 |
| `rules/100900-threat-intel.xml` | 30 |
| `rules/101000-zeek.xml` | 30 |
| `rules/101100-active-directory.xml` | 22 |
| `rules/101200-persistence.xml` | 30 |
| `rules/101300-dns-security.xml` | 8 |
| `rules/101400-tpm-trust.xml` | 7 |
| `rules/101500-correlation.xml` | 10 |
| `rules/101600-asset-defense.xml` | 53 |
| `rules/101700-icmp-network.xml` | 9 |
| `rules/101800-remote-execution.xml` | 6 |
| **Total** | **323** |

The detailed tables later in this section are reference views, not a second
inventory total. Some rows are built-in or documented-only rules that are not in
the 323 public XML count, and the threat-intelligence table cross-references rules
that already belong to the Zeek file. Do not add the table rows together.

### The 332 versus 323 distinction

The two custom-rule figures are intentionally different:

- **332** is the documented project inventory for custom AegisSOC rules.
- **323** is the current Public Edition XML inventory across the 18 shipped rule
  files.

The difference is **9 rules**. It has not been reconciled in this edition. The
six DVWA rules documented below are one known part of the documented inventory
that is not present in the current Public Edition XML tree, but they should not be
assumed to account for all nine differences. Other project-inventory rules may
also be absent, renamed, or held in files that were not copied into this edition.

No claim is made that the discrepancy has been resolved. The correct current
statement is: **the documented project inventory reports 332 custom rules; the
Public Edition ships 323 XML rules.**

### DVWA rules

The following six rules are documented from the project's
`1000500-dvwa-rules.xml` inventory. They illustrate the web-application attack
classes tested against DVWA.

> **Public Edition status:** the file `1000500-dvwa-rules.xml` is **not present**
> in the current Public Edition XML tree. These six rules therefore belong to the
> documented project inventory (the 332 figure) and are **not** part of the 323
> XML count. They have not been live-tested in this edition.

| Rule ID | Level | Description |
|---|---:|---|
| 888800 | 12 | AegisSOC: DVWA Possible Cross-Site Scripting (XSS) Attempt |
| 888801 | 12 | AegisSOC: DVWA Possible Command Injection Attempt |
| 888802 | 12 | AegisSOC: DVWA Possible File Inclusion (LFI/RFI) Attempt |
| 888803 | 12 | AegisSOC: DVWA Possible SQL Injection (SQLi) Attempt |
| 888804 | 5 | AegisSOC: DVWA Login Attempt Detected |
| 888805 | 12 | AegisSOC: DVWA Possible Brute Force Attack - 8 Login Attempts Within 60 Seconds |

### Suricata rules

#### Built-in Wazuh Suricata rules

These are upstream Wazuh rules from `0475-suricata_rules.xml`. They are part of
the 4,502 built-in inventory and are **not** shipped in this Public Edition. They
are listed so the custom Suricata rules can be read in context.

| Rule ID | Level | Description |
|---|---:|---|
| 86600 | 0 | Suricata messages |
| 86601 | 3 | Suricata: Alert - $(alert.signature) |
| 86602 | 0 | Suricata: HTTP |
| 86603 | 0 | Suricata: DNS |
| 86604 | 0 | Suricata: TLS |

#### Custom AegisSOC Suricata rules

Source: `rules/100600-suricata-firewall.xml`. These rules are included in the
323-rule Public Edition inventory. The same file also contains nftables firewall
rules 100650–100653, which are summarized after the Suricata table.

| Rule ID | Level | Description |
|---|---:|---|
| 100600 | 0 | Suricata alert event |
| 100601 | 15 | Suricata MALWARE/C2 |
| 100602 | 14 | Suricata EXPLOIT/PRIVILEGE |
| 100603 | 13 | Suricata C2 INDICATOR |
| 100604 | 12 | Suricata DATA LEAK / policy |
| 100605 | 11 | Suricata exploit signature |
| 100606 | 9 | Suricata SCAN/RECON |
| 100610 | 12 | Suricata HIGH severity |
| 100611 | 8 | Suricata MEDIUM severity |
| 100612 | 4 | Suricata LOW severity |
| 100620 | 15 | 10+ HIGH severity alerts from one source in 60s |
| 100621 | 12 | 30+ alerts from one source in 120s |
| 100630 | 10 | Suricata IPS dropped a packet |

nftables firewall rules in the same file:

| Rule ID | Level | Description |
|---|---:|---|
| 100650 | 6 | Firewall dropped inbound packet from $(srcip) to port $(dstport) |
| 100651 | 11 | PORT SCAN / flood: 20+ firewall drops from $(srcip) in 60s |
| 100652 | 13 | DoS ATTEMPT: 200+ firewall drops from $(srcip) in 60s |
| 100653 | 8 | Firewall dropped forwarded traffic from $(srcip) - possible lateral movement |

### Zeek rules

#### Built-in Wazuh Zeek rules

These are upstream Wazuh rules from `0635-owlh-zeek_rules.xml`. They are part of
the 4,502 built-in inventory and are **not** shipped in this Public Edition.

| Rule ID | Level | Description |
|---|---:|---|
| 66001 | 5 | Zeek: SSH Connection — **UNVERIFIED** |
| 66002 | 5 | Zeek: SSL Connection |
| 66003 | 5 | Zeek: DNS Query |
| 66004 | 5 | Zeek: Connection detail |

> **Unverified rule:** rule ID **66001** was inferred from a partial observation
> of the upstream file and has not been verified against the XML in this edition.
> It must not be treated as confirmed. Verify it against the Wazuh rule file
> before relying on it.

#### Custom AegisSOC Zeek rules

Source: `rules/101000-zeek.xml`. These rules are included in the 323-rule Public
Edition inventory.

| Rule ID | Level | Description |
|---|---:|---|
| 101000 | 0 | Zeek connection record |
| 101001 | 10 | Large outbound transfer |
| 101002 | 8 | Very long connection - possible C2 tunnel |
| 101003 | 10 | Port scan |
| 101004 | 13 | External host connected to exposed service |
| 101010 | 0 | Zeek DNS record |
| 101011 | 10 | Abnormally long DNS query |
| 101012 | 12 | High-entropy DNS label - possible DNS tunneling / DGA |
| 101013 | 9 | DNS DGA behaviour |
| 101014 | 8 | Long TXT query - data-over-DNS pattern |
| 101020 | 0 | Zeek HTTP record |
| 101021 | 8 | Attack tool user-agent |
| 101022 | 13 | WEB ATTACK at L7 |
| 101023 | 11 | Repeated server errors on dynamic page |
| 101030 | 0 | Zeek TLS record |
| 101031 | 8 | Invalid TLS certificate |
| 101032 | 7 | Obsolete TLS version |
| 101040 | 0 | Zeek file record |
| 101041 | 10 | Executable file transferred |
| 101042 | 9 | Suspicious executable download |
| 101050 | 0 | Zeek notice |
| 101051 | 11 | Zeek notice |
| 101052 | 10 | Zeek TLS notice |
| 101060 | 3 | Zeek protocol anomaly |
| 101061 | 6 | DNS protocol anomaly |
| 101070 | 0 | Zeek SSH record |
| 101071 | 10 | SSH brute force seen by Zeek |

> **Level discrepancy:** the project owner's supplied inventory table lists rule
> 101060 at level 2. The current `rules/101000-zeek.xml` sets level 3. The table
> above reflects the XML that ships; the difference is unresolved and should be
> corrected in whichever source is authoritative.

The Zeek threat-intelligence rules 100920, 100921, and 100922 are physically
located in `101000-zeek.xml` so they can be children of the Zeek root rules. They
are listed again in the threat-intelligence section as a cross-reference and are
**not** an additional rule count.

#### Zeek ICMP rules

Source: `rules/101700-icmp-network.xml`. The project owner's supplied table
refers to `101700-z-icmp-network-part02.xml`; the current Public Edition file is
`101700-icmp-network.xml`. These rules are included in the 323-rule inventory.

| Rule ID | Level | Description |
|---|---:|---|
| 101704 | 0 | Zeek ICMP record |
| 101705 | 12 | ICMP flood observed by Zeek |

The same file also contains nftables ICMP rules 101700–101703, 101707, and 101708,
and Zeek ICMP rule 101706.

### Threat-intelligence rules

These rules correlate Wazuh, Suricata, and Zeek events with local CDB lists for
malicious IPs, malicious domains, Tor exits, scanners, critical assets, and
malware hashes. They are included in the 323-rule Public Edition inventory.

Sources: `rules/100900-threat-intel.xml` and the Zeek integration in
`rules/101000-zeek.xml`.

| Rule ID | Level | Description |
|---|---:|---|
| 100910 | 14 | IDS alert from threat-intel malicious IP |
| 100911 | 15 | Internal host contacted a known malicious IP |
| 100912 | 13 | IDS alert involving Tor exit node |
| 100918 | 12 | Zeek connection from malicious IP |
| 100919 | 15 | Zeek connection to malicious IP |
| 100920 | 14 | Zeek DNS lookup of malicious domain |
| 100921 | 13 | Zeek HTTP request to malicious domain |
| 100922 | 13 | Zeek TLS SNI is a known malicious domain |
| 100923 | 15 | Zeek file malware MD5 match |
| 100924 | 15 | Zeek file malware SHA256 match |
| 100925 | 13 | IDS HTTP request to malicious domain |
| 100926 | 14 | IDS DNS lookup of malicious domain |

Do **not** add this table to the Suricata or Zeek custom totals as a separate
inventory. Rules 100920–100922 live in `101000-zeek.xml`; the remaining rules in
this table live in `100900-threat-intel.xml`. The table is a cross-reference, not
a second count.

### Decoders

The Public Edition contains **2 decoder files with 9 `<decoder>` elements**:

| File | Decoders | Coverage |
|---|---:|---|
| `decoders/local_decoder.xml` | 4 | nftables drop, nftables forward drop, nftables simple fallback, sudo command |
| `decoders/aegis-dnsmasq.xml` | 5 | dnsmasq root, query, blocked, reply, cached |
| **Total** | **9** | |

The decoders are statically checked for XML parseability as part of
`tests/test_rule_integrity.py`. They have not been validated against a live Wazuh
manager in this edition, and decoder precedence can differ from static
expectations.

### Detection validation limits

- No live attack traffic was generated for this edition.
- No live Wazuh manager, Suricata sensor, Zeek sensor, Apache/DVWA target, or
  Nessus scanner was used.
- `tests/test_rule_integrity.py` checks XML parseability, unique IDs, levels,
  descriptions, MITRE syntax, references, frequency/timeframe consistency, and
  the manual logtest case index. It does not emulate `wazuh-logtest`.
- The 323-rule deployment to a Wazuh manager on 2026-11-23 is a historical
  report, not re-verified here.
- Built-in Wazuh, SOCFortress, and project-inventory counts are documentation
  snapshots. They are not proof of active rules.
- Rule 66001 is unverified and must be checked against the upstream XML.

## Technology Stack

| Layer | Technology | Public Edition presence |
|---|---|---|
| SIEM | Wazuh manager, indexer, dashboard, API, agents | Rules, decoders, forwarder, tailer, and read-only API client; manager deployment excluded |
| Endpoint telemetry | Wazuh agents, Sysmon, auditd, FIM | Rule content and parsers; agent packages and live configuration excluded |
| Network IDS/IPS | Suricata 6.x | Custom Wazuh correlation rules; Suricata engine/ruleset excluded |
| Network security monitoring | Zeek 9.x | Custom Wazuh rule mappings; Zeek deployment excluded |
| Web target | Apache HTTP Server, DVWA | Not included; documented lab target and DVWA rule inventory |
| Web application firewall | Custom Python WAF design | Not included; dormant/out-of-path design only |
| Threat intelligence | VirusTotal API v3, AlienVault OTX | Read-only clients/enrichment code; no live keys or calls |
| AI provider | Google Gemini API | Provider client and validation gate; live calls opt-in and not executed |
| SOC assistant | Custom Python chatbot | Included; grounded retrieval and evidence-only fallback |
| SOAR | Custom Python SOAR, Shuffle email workflow (documented) | Custom SOAR core included; Shuffle workflow not included |
| Firewall control | nftables via custom Python adapter | Client adapter included; daemon excluded |
| Vulnerability assessment | Nessus | Documented only; no scanner or results included |
| Dashboard | Python standard library HTTP service and UI | Included as Dashboard V2 |
| Data stores | JSONL, SQLite, CDB lists | JSONL/SQLite engines and sanitized CDB examples; live stores excluded |
| Runtime | Python 3.10+ (tested on 3.13), Windows/Linux | Standard library only for the public tests |

## Security Operations Workflow

The intended workflow is deliberately conservative:

1. **Collect.** Wazuh agents, Suricata, Zeek, and application logs produce
   telemetry. In the documented project scope, the lab also uses Nessus for
   vulnerability assessment and Shuffle for an email-security workflow; neither
   is included in this Public Edition.
2. **Decode and normalize.** Wazuh decoders and the Python normalizer convert
   raw records into a bounded event shape. Malformed input is quarantined rather
   than invented.
3. **Detect.** Wazuh rules and Python detectors produce explainable findings with
   severity, confidence, evidence references, and MITRE mappings.
4. **Correlate.** Related findings become an incident. Correlation consumes
   normalized detection/event fields, not raw logs.
5. **Enrich.** VirusTotal, AlienVault OTX, and local CDB lists add context for
   indicators that already appear in the alert. A hit is a lead, not a verdict.
6. **Assist.** The AI worker can summarize and prioritize evidence when a
   provider is explicitly authorized. It must cite only supplied evidence; an
   invalid reply triggers a deterministic fallback.
7. **Review.** A human analyst validates the evidence, decides whether the
   incident is real, and records the decision. The AI cannot approve or escalate.
8. **Decide.** A response action requires a policy decision and, for mutating
   actions, a recorded human approval bound to the action, target, and parameters.
9. **Execute or fail closed.** The SOAR adapter sends structured JSON to an
   authorized local socket. If the socket or approval is absent, the action is
   refused and the failure is recorded.
10. **Verify and document.** Execution is not success until the adapter reads
    back state. Incidents, approvals, failures, and lessons learned are retained
    for audit.

### What is automated

- Alert tailing and forwarding.
- Normalization, deduplication, detection, and correlation.
- Threat-intelligence enrichment for observed indicators.
- Evidence-only chat retrieval and optional AI-assisted analysis.
- SOAR lifecycle, approval recording, TTL, rate limiting, and audit chaining.

### What is not automated

- Production firewall enforcement.
- Host isolation without a reviewed executor and explicit approval.
- AI approval, escalation, or autonomous response.
- Live Nessus scanning or Shuffle workflow execution in this edition.
- Any action that would be unsafe without a human decision.

## Laboratory Environment

The following table is the project owner's private educational laboratory
configuration. It is included for context only.

> **Lab-only warning.** These addresses are environment-specific. They are not a
> public deployment example, not a recommended network design, and must not be
> copied into a production configuration. Replace every address, hostname, and
> credential with values appropriate to your own authorized environment.

| System | Address | Purpose |
|---|---|---|
| Ubuntu SIEM VM | `192.168.1.100` | Central Wazuh environment |
| Windows Host | `192.168.1.3` | Monitored endpoint and dashboard host |
| Apache Server | `192.168.1.50` | Apache and DVWA |
| Windows Server | `192.168.1.200` | Monitored Windows Server |
| Dashboard V2 | `192.168.1.3:8100` | Central SOC interface |

The lab is a flat private network. The SIEM VM is not a gateway, and the project
does not claim network-wide blocking. Suricata is used for detection; the public
edition does not ship an inline IPS configuration. The Windows host runs the
dashboard; it is not presented as a hardened public service.

## Project Scope & Implementation Notes

This section is the authoritative summary of what the project claims, what the
Public Edition contains, what was tested offline, what was live-validated, and
what remains planned or unvalidated.

### 1. Project scope and reported implementation

The project scope includes Wazuh SIEM and endpoint monitoring, Suricata IDS/IPS,
Zeek network security monitoring, Apache and DVWA, a custom Python WAF, VirusTotal,
AlienVault OTX, the Gemini API, a SOC chatbot in Dashboard V2, Nessus vulnerability
assessment, a Shuffle SOAR email-security workflow, a custom Python nftables
firewall controller, and Dashboard V2.

"Reported implementation" means the original project documented the component or
produced historical evidence for it. It does not mean the component is included
here or has passed live end-to-end validation in this edition.

### 2. Source code included in the Public Edition

| Area | Path | What is included |
|---|---|---|
| Detection rules | `rules/` | 18 XML files, 323 Wazuh rules |
| Decoders | `decoders/` | 2 XML files, 9 decoders |
| CDB lists | `conf/lists/` | Sanitized example lists used by rules and engines |
| Network/event engines | `engines/` | Normalization, detection, correlation, dedupe, asset inventory, schema validation |
| AI analysis | `engines/ai_contract.py`, `ai_provider.py`, `incident_analysis.py`, `store_audit.py` | Output contract, provider clients, deterministic gate, tamper-evident store |
| SOAR core | `engines/soar.py`, `aegis_fwctl.py` | Playbooks, incidents, approvals, audit chain, read-only/dry-run adapter |
| Triage integration | `engines/soc_integration.py`, `soc_chatbot.py`, `virustotal.py`, `wazuh_api.py` | Incident/report stores, grounded chat, read-only threat-intel and Wazuh API clients |
| Dashboard V2 | `dashboard_v2/` | Local stdlib HTTP service, UI, integrity check, tests |
| Alert forwarder | `integrations/custom-aegis.py` | Wazuh alert to enriched `aegis.alert.v3` NDJSON |
| Tailer | `tools/aegis-follow.py` | Tails `alerts.json` and feeds the forwarder |
| Tests | `tests/`, `dashboard_v2/tests/` | Offline unit/contract tests and detection fixtures |
| Documentation | `docs/`, `README.md`, `SECURITY.md`, `examples/` | Scope, architecture, status, security, validation, safe examples |

### 3. Offline-tested functionality

Offline tests run on Windows with Python 3.13 and the standard library. No
network calls, live manager, sensor, browser, or external provider are used.

| Suite | Result |
|---|---|
| `python -m unittest discover -s tests -p "test*.py"` | **Ran 376 tests — OK (skipped=7)** |
| `python -m unittest discover -s dashboard_v2/tests -p "test_*.py"` | **Ran 247 tests — OK** |

The seven skips are intentional:

- live `triage-data` store absent (4 tests);
- POSIX-only file-mode checks on Windows (2 tests);
- excluded `scripts/99-verify.sh` (1 test).

A skip is not a pass. The related live properties remain unverified in this
edition. PowerShell may report a non-zero exit code because `unittest` writes
progress to stderr; the authoritative lines are `Ran …` and `OK`.

Offline-tested areas include:

- event schema validation and quarantine behaviour;
- network detection, correlation, and deduplication contracts;
- AI output contract, provider selection, TLS rules, timeout, and fallback;
- SOAR lifecycle, approval binding, protected targets, and fail-closed adapter;
- Dashboard V2 authentication, CSRF, bounded reads, health, and integrity;
- rule XML parseability, unique IDs, level/description/MITRE checks, and manual
  logtest case index;
- detection fixtures for SSH brute force, port scan, DNS anomaly, suspicious
  outbound, PowerShell, web attack, SQL injection, path traversal, ICMP flood,
  and Windows authentication failures.

### 4. Live-validated functionality

**No live end-to-end validation was performed for this Public Edition.** The
following are historical reports or project-scope claims, not reproduced here:

- the 323-rule deployment to a Wazuh manager on 2026-11-23;
- selected `wazuh-logtest` results;
- live Suricata or Zeek rule firing;
- live Apache/DVWA attack detection;
- live VirusTotal, AlienVault OTX, or Gemini API calls;
- live Nessus assessment;
- live Shuffle email workflow;
- live nftables firewall action;
- live browser/Playwright validation of this exact Dashboard V2 tree.

Historical lab notes describe some successful live checks against a private
environment. They are kept as context only. They are not evidence for this public
tree and must not be presented as a public validation result.

### 5. Planned or unvalidated functionality

- Reconcile the 332 documented custom-rule inventory with the 323 shipped XML
  rules.
- Add or explicitly exclude `1000500-dvwa-rules.xml`; do not silently drop the
  six DVWA rules from the inventory.
- Verify built-in Zeek rule 66001 against the upstream XML.
- Validate decoder precedence and matching with `wazuh-logtest`.
- Build a live lab deployment guide and reproduce rule firing with evidence.
- Validate the Suricata and Zeek pipelines against real sensor output.
- Validate Apache/DVWA attack classes end to end.
- Integrate and validate Nessus assessment results.
- Document and validate the Shuffle email-security workflow, or state clearly
  that the custom Python SOAR path replaces it.
- Review the custom Python WAF design before any inline deployment.
- Build and review the nftables daemon side before enabling mutating SOAR actions.
- Regenerate browser/E2E evidence for this exact Dashboard V2 tree.
- Approve a license.
- Pass the G0 gate and define production readiness criteria.

### 6. Gate status and readiness

| Claim | State |
|---|---|
| G0 baseline (original project) | **NO-GO** — 10 of 14 checks lacked evidence in the original project |
| Offline engine/detection tests | **PASS** — 376 tests, 7 skipped |
| Offline Dashboard V2 tests | **PASS** — 247 tests |
| Rule files parse and IDs are unique | **TESTED offline** |
| 323 rules deployed to a Wazuh manager | **Reported historically** (2026-11-23); not re-verified here |
| Live attack traffic / all rules firing | **NOT PROVEN** |
| Production readiness | **NO** — G0 NO-GO |
| License | **UNRESOLVED** — approval required |

**This is not production-ready.** The correct use of this repository is
evaluation, study, code review, and controlled laboratory experimentation after
independent review and authorization.

### 7. Safety model

- No shell or arbitrary command execution in the shipped engines.
- AI is advisory; invalid, invented, or unknown evidence causes a deterministic
  fallback, never a stored success.
- SOAR is not an enforcement tool in this edition. Default execution is dry-run;
  mutating actions need human approval and an authorized local socket; the
  adapter fails closed when no socket exists.
- Secrets live in the environment or ignored local files, never in source.
- External calls are opt-in and use verified TLS; no proxy discovery.
- Dashboard binds to loopback by default.
- These are design properties verified by the included tests, not a claim that
  the original lab deployment was production-ready.

### 8. What is intentionally excluded

The Public Edition excludes:

- installation, hardening, and rollback scripts;
- agent packages and enrollment material;
- active-response/containment automation;
- the firewall-control daemon;
- Apache/DVWA deployment configuration;
- Nessus scanner configuration and results;
- Shuffle workflows and execution evidence;
- the legacy `:8099` dashboard, logs, stores, backups, and screenshots;
- real credentials, keys, certificates, and authentication databases;
- attack-simulation tooling and private evidence packs.

See [`docs/PUBLIC_EDITION_SCOPE.md`](docs/PUBLIC_EDITION_SCOPE.md) for the full
exclusion and sanitization record.

## Future Development

The next work should reduce uncertainty before adding features:

1. **Reconcile the rule inventory.** Identify the nine-rule difference between
   the 332 documented custom inventory and the 323 public XML rules. Decide
   whether `1000500-dvwa-rules.xml` and any other missing files belong in the
   public source.
2. **Verify built-in rules.** Confirm rule 66001 and the full built-in Suricata
   and Zeek IDs against the upstream Wazuh files used by the project.
3. **Validate decoders.** Run `wazuh-logtest` against representative nftables,
   sudo, and dnsmasq lines on an authorized manager.
4. **Reproduce the live lab.** Document a clean deployment and capture evidence
   for agent enrollment, rule firing, Suricata/Zeek ingestion, and Dashboard V2.
5. **Validate the web path.** Exercise Apache/DVWA with SQL injection, XSS, LFI,
   command injection, login, and brute-force cases, then record which rules fire.
6. **Integrate Nessus properly.** Define how assessment findings enter the SOC
   workflow, how they are deduplicated, and how they are distinguished from
   exploitation alerts.
7. **Define the email-security workflow.** Document whether Shuffle remains the
   intended orchestrator or whether the custom Python SOAR path replaces it, and
   validate the chosen path.
8. **Review the WAF design.** Keep it out of path until its threat model,
   bypass cases, logging, and failure behaviour are reviewed.
9. **Review the firewall daemon.** The public adapter is fail-closed, but the
   daemon side needs target policy, TTL, rollback, and audit review before any
   mutating action is enabled.
10. **Regenerate browser evidence.** Produce Playwright or equivalent evidence
    for this exact Dashboard V2 tree, not a historical snapshot.
11. **Decide the license.** Do not describe the project as open source until the
    owner and contributors approve a license.
12. **Re-run the G0 gate.** Production readiness requires evidence, not a larger
    feature list.

## Project Information

| Item | Value |
|---|---|
| Project name | AegisSOC |
| Edition | Public Edition |
| Repository type | Source and documentation excerpt |
| Status | Evaluation / non-production |
| Baseline gate | **G0 NO-GO** |
| Production readiness | **No** |
| License | **None granted yet** — see `LICENSE_SELECTION_REQUIRED.md` |
| Runtime for offline tests | Python 3.10+ (tested on Python 3.13), standard library only |
| Test environment | Windows, PowerShell, no network, no live provider, no live manager |
| Primary SIEM | Wazuh |
| Network monitoring | Suricata, Zeek |
| Threat intelligence | VirusTotal, AlienVault OTX |
| AI provider | Google Gemini API (opt-in) |
| Dashboard | Dashboard V2, `127.0.0.1:8100` by default |
| Original private project | Not included; referenced only for scope and history |

## Documentation Map

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — components, data flow, trust boundaries, project scope versus shipped source.
- [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md) — implemented, configured, tested, partial, reported, and planned work.
- [`docs/PUBLIC_EDITION_SCOPE.md`](docs/PUBLIC_EDITION_SCOPE.md) — what was included, excluded, and sanitized.
- [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md) — review method, findings, and residual risk.
- [`docs/VALIDATION_REPORT.md`](docs/VALIDATION_REPORT.md) — commands and results from the public-copy validation.
- [`SECURITY.md`](SECURITY.md) — vulnerability reporting and handling.
- [`tests/README.md`](tests/README.md) — test layout and evidence.
- [`examples/README.md`](examples/README.md) — safe configuration examples.
- [`dashboard_v2/README.md`](dashboard_v2/README.md) — Dashboard V2 launch, recovery, and limits.

## Contributing and Security Disclosure

Do not open a public issue containing a suspected secret or an exploitable
detail. Follow [`SECURITY.md`](SECURITY.md).

Before contributing, read the scope and status documents. Do not add live
credentials, private lab addresses, runtime stores, or deployment automation to
the public tree. Do not describe a component as validated unless you can point to
reproducible evidence.

## Disclaimer

Provided as-is for evaluation and research. No warranty, no support commitment,
and no authorization to reuse until a license is approved. You are responsible
for lawful, authorized deployment and for replacing every example value (IP
addresses, hostnames, credentials, asset lists) before use.

The laboratory table is included only to document the original educational
environment. It is not a deployment recipe. The project is not production-ready,
the G0 gate remains NO-GO, and no live end-to-end validation is claimed for this
Public Edition.
## Third-Party Tools & Resources

AegisSOC integrates with several open-source security tools and projects. The following resources provide access to the official source code, downloads, and installation documentation.

| Tool | Purpose | Official Resource |
|---|---|---|
| **SOCFortress Wazuh Rules** | Community-maintained Wazuh detection rules and integrations used as an additional detection resource. | [GitHub Repository](https://github.com/socfortress/Wazuh-Rules) · [Download ZIP](https://github.com/socfortress/Wazuh-Rules/archive/refs/heads/main.zip) |
| **DVWA** | Damn Vulnerable Web Application, used as a controlled web security testing environment for validating web attack detection. | [GitHub Repository](https://github.com/digininja/DVWA) · [Download ZIP](https://github.com/digininja/DVWA/archive/refs/heads/master.zip) |

### Installation Resources

**SOCFortress Wazuh Rules**
- Official repository: https://github.com/socfortress/Wazuh-Rules
- Review the installation instructions before deploying.
- Back up existing Wazuh rules and check for duplicate Rule IDs before installation.

**DVWA**
- Official repository: https://github.com/digininja/DVWA
- Follow the official installation guide.
- Deploy only in an isolated, authorized lab environment. Never expose DVWA to the public Internet.

### Third-Party Attribution

SOCFortress Wazuh Rules and DVWA are independent open-source projects maintained by their respective owners and contributors. They are not owned by the AegisSOC project. Please refer to each project's repository for its license, usage terms, and contribution guidelines.
