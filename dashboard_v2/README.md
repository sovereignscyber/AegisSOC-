# AegisSOC Dashboard V2

Independent, additive, localhost-only SOC dashboard on `127.0.0.1:8100`.
It never starts, configures, writes to, or verifies the legacy dashboard on
`:8099`.

> Governance: **G0 is NO-GO**. This is a local evaluation service, not a
> production deployment. SOAR execution is disabled. Live AI is opt-in.

## Launch

From the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File dashboard_v2\launch.ps1
```

`launch.ps1` loads PBKDF2 verifiers from `dashboard_v2/credentials.json` into
`AEGIS_V2_USERS`, clears fallback credential variables and starts V2. That file
contains **salt + hash only, never a plaintext password**, and is ACL-restricted
to the installing user. Credentials reach the process through the environment;
no password is written to source, logs, or API responses.

To generate verifiers for a new user, run
`soc_integration.hash_password(password)` and place the returned `salt`/`hash`
plus a `role` under `users` in `credentials.json`, then restart V2. For an
ad-hoc launch you can instead export `AEGIS_V2_USERS` yourself as
`{"user": {"salt": "...", "hash": "...", "role": "admin|l2|analyst|viewer"}}`.
`AEGIS_SOC_USERS` and `AEGIS_TRIAGE_USER/PASS` remain supported as fallbacks,
but V2 credentials win. Never commit a plaintext password.

Optional:

| Variable | Purpose |
| --- | --- |
| `AEGIS_LLM_PROVIDER` | selects the AI provider only; it never authorizes live execution |
| `AEGIS_LLM_CMD`, or `AEGIS_LLM_BASE` + `AEGIS_LLM_KEY` + `AEGIS_LLM_MODEL` | external provider configuration; **ignored** unless the launcher is explicitly authorized |
| `AEGIS_WAZUH_API_URL`, `AEGIS_WAZUH_API_USER`, `AEGIS_WAZUH_API_PASSWORD`, `AEGIS_WAZUH_CA_BUNDLE` | read-only Wazuh status |
| `VIRUSTOTAL_KEY` (or `AEGIS_VT_API_KEY`), `ABUSEIPDB_KEY`, `OTX_KEY` | loaded into the V2 process; VirusTotal drives read-only live lookups, the others are status-only |

Live-provider authorization is separate from selection and configuration. AI
environment variables and API keys configure providers but never authorize live
execution. Keep secrets in the environment or configuration files, never in
command-line arguments.

From the repository root, an explicit decision to allow external provider
calls looks like:

```powershell
.\dashboard_v2\launch.ps1 -AllowLiveProvider
```

This switch is the only way the launcher passes `--allow-live-provider` to V2.
Without it, the launcher does not authorize live-provider execution even if every
AI variable is populated. Supplying it is an explicit authorization decision and
may enable external provider calls when a live provider is selected and
configured.

Verify: `GET http://127.0.0.1:8100/healthz` (no auth required).

## Recovery

- **Port in use:** find the owner with
  `Get-NetTCPConnection -LocalPort 8100 -State Listen` and stop **only** that
  PID. Never stop the process owning `:8099`.
- **Integrity NOT VERIFIED:** `/api/v2/health` lists the exact files whose
  startup and on-disk hashes differ. Review the change; if intentional,
  regenerate the expected artifact with `python -m dashboard_v2 --write-manifest`
  and restart V2. A running process only reads the manifest at startup.
- **Stale or empty views:** check `data.last_event_ts` and `data.files` in
  `/api/v2/health`. Do **not** truncate, rewrite, or reset JSONL stores;
  V2 reads a bounded tail and closes each file immediately.
- **Forgotten credentials:** regenerate `salt`/`hash` in `credentials.json` with
  a new password and restart V2 with `launch.ps1`. The previous verifier stops
  working immediately; there is no password recovery path.

## Limitations

- G0 NO-GO: local/non-production only.
- Offline chat is deterministic and English; Arabic answers require a configured
  external provider. Every answer is labelled `mode: ai | evidence-only`.
- SOAR is read-only; the 11 safety requirements are listed at `/api/v2/soar`.
- Runtime integrity covers the V2 + engine source files this process loads.
  It cannot prove the legacy `:8099` process matches its disk image.
- V2 writes only under `triage-data/v2/`; legacy incidents are read-only history.
- Each Basic-auth challenge issues a fresh CSRF token on `/api/v2/session` or
  `/api/v2/bootstrap`; use the token from the most recent call.

## Acceptance evidence (historical, 2026-11-20/21)

The numbers below are from the original private lab and are kept for context.
The reproducible public-edition results are recorded in
[`docs/IMPLEMENTATION_STATUS.md`](../docs/IMPLEMENTATION_STATUS.md).

- `python -m py_compile` on all V2 modules: PASS.
- `python -m unittest discover -s dashboard_v2/tests -p "test_*.py"`: PASS in the
  original lab (18 tests at the time). The public edition ships 4 test modules
  covering 247 tests; see the status document.
- `node --check` on extracted `v2.js`: PASS; 0 inline `style=`/`on*=` attributes.
- Playwright headless, 15/15 sections rendered, 0 `[object Object]`, 0 raw-HTML
  leaks, 0 console/page errors.
- Live smoke: `/healthz`, `/`, both static assets, all API groups 200;
  integrity verified and release manifest matched; parent store hashes unchanged
  before/after; `:8100` bound to `127.0.0.1` only; the legacy `:8099` process unchanged.
- Snapshot: overview read 3,930 real events / 4 endpoints; chat returned 12
  evidence refs in `evidence-only` mode with no live provider configured.
