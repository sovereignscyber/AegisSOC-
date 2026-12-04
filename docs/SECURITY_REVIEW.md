# Security Review

**Scope:** the public tree `AegisSOC-Public/`
**Date:** 2026-12-04
**Reviewer:** automated scan plus manual source review of the shipped paths
**Verdict:** no live secrets or private infrastructure identifiers were found in
the reviewed source. Residual risks remain and are listed below. This is not a
penetration test, a certification, or a production-readiness statement.

## 1. Method

1. Inventoried the original project and identified sensitive/runtime classes.
2. Copied only approved source into the public tree; never modified the original.
3. Ran pattern scans over the public tree for:
   - private keys and common token formats (OpenAI/Gemini/GitHub/Slack),
   - assignments to `api_key`, `secret`, `password`, `token`, `bearer`,
   - RFC 1918 addresses and lab hostnames,
   - email addresses and Windows user-profile paths,
   - runtime/secret filenames (`.env`, `credentials.json`, `*.pem`, `*.key`,
     `*.db`, `*.jsonl`, `*.log`, backups).
4. Manually reviewed authentication, AI gate, SOAR execution, TI/API clients,
   the forwarder, and the dashboard launcher.
5. Re-ran the offline suites and the sanitization scan after every change.

## 2. Findings

### 2.1 Secrets

| Check | Result |
|---|---|
| Private-key headers (`BEGIN … PRIVATE KEY`) | None |
| Known provider token formats | None |
| Hardcoded password/secret assignments | None (only environment lookups and test sentinels) |
| Real emails | None |
| Real Windows profile paths | None |
| `credentials.json`, `conf/vars.env`, `.env` | Absent; replaced by examples and `.gitignore` rules |

Test files intentionally contain obvious fake values such as
`local-ai-l1-test-secret`, `F01-ANALYSIS-SENTINEL`, and `SENTINEL-TOKEN-123`.
They are test fixtures for “do not persist/log the secret” assertions, not live
credentials. `conf/lists/malicious-hash` contains the well-known EICAR test
hashes, which are safe anti-malware test strings.

### 2.2 Infrastructure identifiers

| Check | Result |
|---|---|
| RFC 1918 addresses | None in source, configuration, fixtures, or examples after sanitization. Four unique lab addresses appear only in the README laboratory table, explicitly labelled lab-only. |
| Lab hostnames (`Ubuntu-appache`, `DC01`, `Kali`, `REDTEAM`) | Replaced in source; old names appear only in the sanitization replacement table |
| Example networks | RFC 5737 ranges only in source and examples |
| Remaining recognizable paths | `/var/ossec`, `/etc/aegis`, `/var/lib/aegis`, `/run/aegis` — product conventions, not secrets |

The README laboratory table is the only intentional private-address exception.
It documents the owner's educational lab, not a live configuration. The addresses
must be replaced before reuse and must not be copied into production.

### 2.3 Authentication and session handling (Dashboard V2)

Observed controls:

- PBKDF2 password verifiers loaded from `AEGIS_V2_USERS`; no plaintext password
  in source, logs, or API responses.
- Basic auth plus a per-session CSRF token for state-changing calls.
- Request body capped at 64 KiB.
- Default bind is `127.0.0.1`; `AEGIS_V2_BIND` is an explicit override.
- Launch script clears fallback credential variables before starting.

Limits:

- The service is plain HTTP on loopback. Do not expose it directly to an
  untrusted network; put a reviewed TLS reverse proxy in front if you must.
- No multi-factor authentication, account lockout, or centralized identity.
- PBKDF2 iteration count is configurable; the example is not a production
  policy.

### 2.4 AI path

Observed controls:

- Provider selection is explicit; absent means `offline`.
- HTTPS required, certificate verified, redirects refused, proxy environment
  ignored.
- Output validated field-by-field against the input; unknown evidence rejects
  the reply and triggers a deterministic fallback.
- Provider failure/timeout is recorded as fallback, never as a successful
  analysis.
- Live execution requires an explicit launcher flag; keys alone do not
  authorize it.

Limits:

- A valid-looking but wrong model answer is a reasoning risk, not a code bug;
  human review is still required.
- The local OpenCode provider path requires an explicitly configured loopback
  base; do not point it at a shared or remote service without review.

### 2.5 SOAR and response

Observed controls:

- Read-only/dry-run default.
- Mutating action requires a recorded human approval bound to action, target,
  and parameters, with TTL and hourly rate limit.
- Protected networks are refused before execution.
- The adapter sends structured JSON to a local socket, opens no shell, reads
  back state, and fails closed when no socket exists.
- AI identities cannot approve or escalate.

Limits:

- This edition ships no executor daemon and no production response policy.
- The adapter’s safety is only as good as the independently reviewed daemon on
  the other side of the socket.
- Enabling execution without a target/TTL policy review would be unsafe.

### 2.6 Forwarder and external enrichment

Observed controls:

- Enrichment keys come from environment/config, never source.
- TLS is verified; responses are size-capped; keys are not logged.
- Only indicators already in the alert are looked up; no uploads or scans.
- Optional webhook uses an HMAC secret from configuration.

Limits:

- The webhook URL is operator-controlled. An operator who points it at an
  internal service creates an SSRF-like condition; restrict egress and review
  configuration.
- Third-party TI data is untrusted input; do not treat a score as ground truth.

### 2.7 Dangerous material intentionally excluded

`scripts/`, `active-response/`, `agents/`, attack simulation, live stores,
backups, and credentials were excluded. This removes the highest-impact
operational code from the public surface, but it also means the public edition
cannot reproduce the lab deployment.

## 3. Residual risk

| Risk | Severity | Note |
|---|---|---|
| Pattern scans cannot prove absence of all sensitive values | Medium | Manual review covered text files, not binary payloads (none expected) |
| No live deployment validation | High for claims, low for source | Offline tests are not a live security assessment |
| Plain HTTP dashboard on loopback | Low if loopback-only, high if exposed | Enforce loopback/reverse proxy |
| AI reasoning errors | Medium | Human review required; gate prevents fabricated evidence, not bad judgment |
| Rule false negatives / dead rules | Medium | Static checks do not prove live firing |
| Documented 332 vs shipped 323 inventory | Medium for claims | Nine-rule difference is unresolved; DVWA file is absent |
| Built-in rule 66001 unverified | Low | Inferred from a partial observation; verify before use |
| Executor daemon absent | Low here, high if added casually | Fail-closed is intentional |
| No license | Legal, not technical | Reuse is not granted |
| Test sentinels could be mistaken for secrets | Low | Documented here; they are fake |

## 4. What was not reviewed

- The original private deployment, hosts, firewall, Wazuh manager, and data.
- Excluded scripts, agents, active-response, and lab tooling.
- Third-party Wazuh, Suricata, Zeek, or TI provider implementations.
- Binary artifacts, browser extensions, or hosting configuration (none shipped).
- Legal ownership and license compatibility (owner action required).

## 5. Handling a suspected leak

Follow [`../SECURITY.md`](../SECURITY.md). If a real credential is found, rotate
it at the source first; deleting it from the current tree does not invalidate
copies, forks, caches, or history.
