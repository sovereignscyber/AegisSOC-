# Tests

Offline unit and contract tests. Standard library only; no network, no live
provider, no Wazuh manager, no dependency installation.

Run from the repository root:

```bash
python -m unittest discover -s tests -p "test*.py"
python -m unittest discover -s dashboard_v2/tests -p "test_*.py"
```

Expected on the reviewed tree:

| Suite | Result |
|---|---|
| `tests/` | **376 tests — OK (skipped=7)** |
| `dashboard_v2/tests/` | **247 tests — OK** |

PowerShell may show `NativeCommandError` or exit code 1 because `unittest`
writes progress to stderr. Trust the `Ran …` and `OK` lines.

## Layout

```
tests/
  test_event_schema.py         aegis.event.v1 shape, timestamps, quarantine
  test_detection_pipeline.py   raw → net → event → detection
  test_engines.py              engine/asset/intelligence contracts
  test_correlation.py          cross-source incidents
  test_event_dedup.py          consumer-side identity and conflicts
  test_ai_provider.py          provider selection, TLS, timeout, size, key handling
  test_ai_store.py             durable store, hashes, audit, concurrency
  test_ai_triage_view.py       AI/triage read-model
  test_incident_analysis.py    context, prompt, gate, fallback
  test_soar.py                 playbooks, approvals, TTL, rate limit, audit, fail-closed
  test_k31_replay.py           producer/follower replay and idempotence
  test-aegis-forwarder.py      forwarder record shape and enrichment guards
  test_virustotal.py           read-only TI client
  test_wazuh_live_alerts.py    Wazuh alert parsing bounds
  test_zeek_telemetry.py       Zeek normalization
  test_soc_chatbot.py          grounded chat retrieval
  test_v2_launch_authorization.py  launcher/provider authorization
  test_v2_web_ui.py            V2 markup/UI safety
  test_linux_compat.py         POSIX file-mode expectations
  test_rule_integrity.py       XML parse, unique IDs, MITRE/reference sanity, case index
  fixtures/detection/          10 raw/expected detection fixtures
  logtest-cases.txt            manual wazuh-logtest cases with EXPECT ids
dashboard_v2/tests/
  test_v2.py                   HTTP service, auth, CSRF, views, health, integrity
  test_ai_l1.py                AI worker, provider gate, manifest coverage
  test_l2_investigation.py     L2 workflow and evidence identity
  test_synthetic_provenance.py provenance gate and adversarial replies
```

## Why seven tests skip

| Reason | Count | Meaning |
|---|---|---|
| Live `triage-data` absent | 4 | These assert invariants on real stores; nothing to read here |
| POSIX-only file modes on Windows | 2 | `chmod 0600` cannot be checked on NTFS |
| `scripts/99-verify.sh` absent | 1 | The deployment verifier is intentionally excluded |

A skip is not a pass. The related live properties remain unverified in this
edition.

## What the tests do not prove

- That rules fire correctly against a real Wazuh manager.
- That decoders match real vendor logs end to end.
- That the dashboard behaves correctly in a browser against real data.
- That an external AI provider is safe, available, or accurate.
- That a response action is safe to enable.
- That the private deployment was secure.

For rule firing, use `tests/logtest-cases.txt` with `wazuh-logtest` on a manager
you are authorized to test. For everything else, build your own live acceptance
evidence.

## Fixtures and example values

Fixtures use synthetic traffic and documentation-range IPs (RFC 5737). They are
not captures of a real network. The known EICAR hashes in `conf/lists/` are
standard anti-malware test values.

## Excluded tests

`test-aegis-metrics.py`, `test_dashboard_ingest_visibility.py`,
`test_ingest_durability.py`, `test_opencode_launcher.py`,
`test_run_from_windows_ssh_auth.py`, `test_soc_integration.py`, and
`dashboard_v2/tests/test_p3_ai_investigation_quality.py` are not shipped. The
first six depend on excluded tooling/data; the last fails identically in the
original private tree. See `docs/PUBLIC_EDITION_SCOPE.md`.
