# Security Policy

## Scope

This repository is a **public, source-only edition** of an evaluation-stage SOC
platform. It is not a hosted service and is not production-ready.

In scope for reports:

- Secret leakage in the published tree (keys, tokens, passwords, private keys,
  certificates, authentication databases).
- Remaining private infrastructure details (real internal IPs, hostnames,
  usernames, absolute machine paths) that were missed by sanitization.
- Vulnerabilities in the shipped Python code: authentication/session handling,
  the SOAR approval/execution path, the AI output gate, path handling, TLS
  verification, injection, unsafe deserialization, or denial of service.
- Rule/decoder logic that could cause a dangerous false negative or a
  destructive response.

Out of scope:

- The original private lab deployment, its hosts, or its data.
- Missing features, non-production status, or the absence of a license — these
  are documented known limitations, not vulnerabilities.
- Findings that require a deployment that is explicitly excluded from this
  edition (see `docs/PUBLIC_EDITION_SCOPE.md`).

## Reporting

**Do not open a public issue for a suspected secret or exploitable finding.**

Report privately to the repository owner/maintainer through the private channel
they publish on the hosting profile. If no private channel is available, open a
minimal public issue asking for a private contact method — without details.

Include:

- the affected file and line,
- what the issue is and why it matters,
- a minimal reproduction (no live secrets, no third-party data),
- whether the value is still valid (for leaked credentials).

## Handling

1. Acknowledge and triage.
2. If a real secret is confirmed, treat it as compromised: rotate/revoke it at
   the source. Removing it from the current tree does not remove it from Git
   history or forks.
3. Patch, add a regression test where practical, and credit the reporter if
   they want credit.
4. Publish a short advisory only after the fix and any rotation are complete.

## Known limitations you must not mistake for guarantees

- The public tree was scanned for common secret and private-IP patterns, but a
  pattern scan cannot prove the absence of every sensitive value. See
  `docs/SECURITY_REVIEW.md` for the exact method and limits.
- Example IP addresses use RFC 5737 / RFC 3849 documentation ranges. Any
  resemblance to a real network is accidental; replace all examples before use.
- The dashboard is a local evaluation service. Binding it to a non-loopback
  interface, exposing it to an untrusted network, or enabling live AI without
  authorization is outside the reviewed configuration.
- SOAR execution is read-only/dry-run by default and fails closed without an
  authorized local executor socket. Do not add an executor without an
  independent review of target policy, TTL, approval binding, and audit.
- No license is granted yet, so there is no supported distribution to patch.
  Security fixes are still accepted and applied to this tree.
