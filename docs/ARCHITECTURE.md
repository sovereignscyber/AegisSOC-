# Architecture

**Status:** describes the source shipped in this public edition and, where
explicitly labelled, the wider project scope. It is an evaluation architecture,
not a production deployment. See
[`IMPLEMENTATION_STATUS.md`](IMPLEMENTATION_STATUS.md) for evidence and
[`PUBLIC_EDITION_SCOPE.md`](PUBLIC_EDITION_SCOPE.md) for exclusions.

## Scope and component availability

The documented project scope is wider than this Public Edition. A component can be
part of the project architecture without its deployment code, configuration, or
live evidence being present here.

| Component | Project role | Public Edition state |
|---|---|---|
| Wazuh SIEM and endpoint monitoring | Central manager, indexer, API, agents, decoders, rules | Rules, decoders, forwarder, tailer, and read-only API client included; manager/agent deployment excluded |
| Suricata IDS/IPS | Network intrusion detection and IPS drop telemetry | Custom Wazuh correlation rules included; Suricata engine, ruleset, and inline IPS configuration excluded |
| Zeek network security monitoring | Connection, DNS, HTTP, TLS, file, notice, SSH metadata | Custom Wazuh rule mappings included; Zeek deployment and log pipeline excluded |
| Apache and DVWA | Web application target for detection testing | Not included; documented lab target and DVWA rule inventory only |
| Custom Python WAF | Dormant, out-of-path HTTP inspection design | Not included as a module; design scope only |
| VirusTotal | Read-only threat-intelligence lookup | Read-only client and enrichment path included; no live key or call |
| AlienVault OTX | Read-only threat-intelligence enrichment | Enrichment code included; no live key or call |
| Gemini API | External AI provider for bounded analysis and chat | Provider client and validation gate included; live calls opt-in and not executed |
| SOC chatbot | Grounded assistant over allowlisted SOC stores | Included; offline/evidence-only mode tested |
| Nessus | Vulnerability assessment | Not included; no scanner configuration or results |
| Shuffle SOAR email workflow | Documented email-security workflow | Not included; no workflow export or execution evidence |
| Python nftables firewall controller | Structured firewall-control adapter | Client adapter included; daemon and production policy excluded |
| Dashboard V2 | Local SOC interface | Included; 247 offline tests pass on this tree |

The Public Edition ships **18 rule files with 323 XML rules** and **2 decoder
files with 9 decoders**. The project's documented custom-rule inventory reports
**332** rules; the nine-rule difference is not reconciled here. The six DVWA rules
in `1000500-dvwa-rules.xml` are part of the documented inventory but the file is
not present in this tree.

## 1. Design intent

The platform is a set of small, stdlib-only Python engines around an existing
Wazuh manager. It separates five concerns:

1. **Telemetry normalization** — turn Wazuh alerts, Suricata `eve.json`, and
   Zeek logs into one event shape (`aegis.event.v1`).
2. **Detection** — produce explainable findings with evidence references, not
   opaque scores.
3. **Correlation** — group events into an incident without re-parsing raw logs.
4. **Analysis support** — give a human or an AI analyst bounded, validated
   context; never let the model invent facts or act directly.
5. **Response decision** — require explicit, human-bound approval before any
   mutating action, and fail closed when the execution path is absent.

## 2. Runtime topology

The original lab ran everything on one SIEM VM plus a Windows analyst host.
This public edition ships the Python/rules/docs, **not** the deployment scripts
or machine configuration.

```mermaid
flowchart LR
  subgraph Manager["Wazuh manager (external, not shipped)"]
    A1["agents / decoders"]
    A2["alerts.json"]
    A3["Wazuh API"]
  end

  subgraph Host["Analyst host or SIEM VM"]
    F["tools/aegis-follow.py<br/>tailer"]
    C["integrations/custom-aegis.py<br/>enrich + aegis.alert.v3"]
    S[("SOC stores<br/>triage-data/*.jsonl")]
    E["engines/<br/>normalize, detect, correlate"]
    V["dashboard_v2<br/>127.0.0.1:8100"]
    AI["AI worker<br/>offline by default"]
    SOAR["SOAR core<br/>read-only / dry-run"]
  end

  A2 --> F --> C --> S
  A3 -. "read-only status" .-> V
  S --> E
  S --> V
  E --> AI
  AI --> V
  SOAR --> V
  V -. "human approval" .-> SOAR
```

## 3. Components in the shipped source

The table below covers the source that is actually present in this edition. It
does not include the Apache/DVWA target, Nessus, Shuffle, or the sensor
deployments described in the project scope.

| Component | Files | Responsibility |
|---|---|---|
| Follower | `tools/aegis-follow.py` | Tail `alerts.json` with an inode/offset checkpoint; one producer process per alert; non-blocking instance lock |
| Forwarder | `integrations/custom-aegis.py` | Build `aegis.alert.v3`, de-duplicate, optionally enrich IOCs (AbuseIPDB, VirusTotal, OTX), append NDJSON, optional signed webhook |
| Normalizer | `engines/event_schema.py` | Validate and normalize to `aegis.event.v1`; preserve source identity/time; quarantine instead of inventing fields |
| Network detection | `engines/netdetect.py` | Parse Suricata/Zeek/Wazuh inputs into `aegis.net.v1`; emit `aegis.detection.v1`; maintain asset inventory |
| Correlation | `engines/correlation.py` | Build `aegis.incident.v1` from detection outputs and event fields; never re-parse raw logs |
| Dedupe | `engines/event_dedup.py` | Consumer-side event identity so two different facts cannot share one `event_id` |
| Data audit | `engines/store_audit.py` | Hard invariant checks over JSONL stores; non-zero exit on failure |
| AI contract | `engines/ai_contract.py` | Strict `aegis.ai.v1` validator; closed enums; evidence must match input |
| AI providers | `engines/ai_provider.py` | Explicit provider selection; HTTPS + certificate verification; loopback-only local provider; no proxy discovery |
| Incident analysis | `engines/incident_analysis.py` | Bounded context/prompt, one provider call, strict reply validation, deterministic gate and fallback |
| SOAR core | `engines/soar.py` | Playbooks, incident/action state machine, approvals, TTL, rate limit, audit chain; mutating actions refused without an executor |
| Executor adapter | `engines/aegis_fwctl.py` | Structured JSON over a local socket; no shell; reads back state; fails closed with no socket |
| Integration layer | `engines/soc_integration.py` | Incidents, reports, review, escalation, chat stores; AI cannot approve or escalate |
| Grounded chat | `engines/soc_chatbot.py` | Fixed read-only retrieval over allowlisted stores; bounded evidence packet; no LLM-supplied SQL/shell |
| Threat intel | `engines/virustotal.py` | Read-only lookups for already-observed indicators; key never logged or returned |
| Wazuh API | `engines/wazuh_api.py` | Minimal read-only client; credentials from environment; nothing written to disk |
| Dashboard V2 | `dashboard_v2/` | Local HTTP service, UI, auth/CSRF, bounded reads, source-integrity check, health/status APIs |

## 4. Data flow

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

Key properties:

- The raw record is always retained by reference (`raw_ref`); normalization
  quarantines malformed input instead of fabricating fields.
- Detection findings carry rule ID, severity, confidence, explanation, evidence
  references, and MITRE entries flagged `observed: true|false`.
- AI output is a proposal. The gate rejects invented evidence and falls back on
  timeout, malformed replies, or provider failure.
- Approval, execution, and verification are separate recorded states. A failed
  or unverified execution is never reported as success.
- The dashboard reads bounded tails and closes files; it does not rewrite or
  truncate stores.

## 5. Trust boundaries

| Boundary | Control |
|---|---|
| Network → dashboard | Loopback bind by default; Basic auth with PBKDF2 verifiers; per-session CSRF token; request body cap |
| Dashboard → stores | Read-only bounded tail reads; writes confined to `triage-data/v2/`; no arbitrary path input |
| AI provider → platform | Explicit opt-in; HTTPS with certificate verification; no redirects/proxies; strict schema validation; evidence cross-check |
| AI → response | AI identities cannot approve or escalate; only an authenticated human role can |
| SOAR → infrastructure | Dry-run default; human approval bound to action/target/params; protected networks; rate limit; TTL; audit chain; fail closed |
| Wazuh API / TI → platform | Read-only clients; credentials from environment; secrets never logged or returned |
| Repository → public | Source-only; credentials, runtime data, backups, deployment automation excluded (see scope doc) |

## 6. Deployment assumptions that are not shipped

This edition intentionally omits:

- installation and hardening scripts (`scripts/`),
- agent packages and enrollment material (`agents/`),
- active-response configuration (`active-response/`),
- the firewall-control daemon behind `aegis_fwctl.py`,
- Apache/DVWA deployment and the `1000500-dvwa-rules.xml` file,
- Nessus scanner configuration and results,
- Shuffle workflows and email-security execution evidence,
- real dashboards on `:8099`, real logs, real stores, and real credentials,
- attack-simulation tooling and evidence.

You must design and review those pieces yourself. The source here is not a
turnkey deployment and must not be presented as one.

## 7. What this architecture does not provide

- High availability, horizontal scaling, or a message bus.
- A hardened multi-tenant deployment or internet-facing service.
- Proof that every rule fires correctly on live traffic.
- A guarantee that the AI provider is correct, available, or safe to enable.
- A response executor suitable for production without independent review.

## 8. Detection content architecture

Detection content is layered by source and ownership:

| Layer | Documented count | Public Edition treatment |
|---|---:|---|
| Wazuh built-in | 4,502 | Upstream content; not shipped here. Built-in Suricata (`0475`) and Zeek (`0635`) rules are referenced, not copied. |
| SOCFortress | 2,245 | Community content; counted in the documented inventory, not shipped here. |
| Custom AegisSOC | 332 | Project inventory. The public XML tree currently contains 323 of these rules. |
| **Documented total** | **7,079** | Inventory snapshot; not proof that every rule is loaded or active. |

Custom rules are grouped by Wazuh ID range and domain: SSH/auth (100100), FIM
(100200), audit/privilege escalation (100300), web (100400), malware (100500),
Suricata/firewall (100600), Windows/Sysmon (100700), self-defence (100800),
threat intelligence (100900), Zeek (101000), Active Directory (101100),
persistence (101200), DNS security (101300), TPM/trust (101400), correlation
(101500), asset defence (101600), ICMP/network (101700), and remote execution
(101800).

The nine-rule gap between 332 and 323 is not reconciled. Do not describe the
public tree as containing the complete 332-rule project inventory.
