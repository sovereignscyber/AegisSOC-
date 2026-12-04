# Examples

Safe placeholders for files that are **not** shipped from the private lab.

> Every value here is fake. Replace it. Do not commit the real files.
> `conf/vars.env` and `dashboard_v2/credentials.json` are ignored by
> `.gitignore` on purpose.

| Example | Copy to | Purpose |
|---|---|---|
| `aegis.env.example` | `conf/vars.env` | Optional AI/TI/Wazuh values read by the V2 launcher and forwarder |
| `credentials.json.example` | `dashboard_v2/credentials.json` | PBKDF2 user verifiers for Dashboard V2 |
| `playbook-block-ip.json` | Any reviewed playbook store | Example SOAR playbook (dry-run by default) |
| `critical-assets.example` | Replace `conf/lists/critical-assets` | CDB asset list shape |

## Generate a real credential entry

From the repository root:

```bash
python -c "import sys; sys.path.insert(0,'engines'); import soc_integration as si, json; print(json.dumps(si.hash_password('YOUR-NEW-PASSWORD'), indent=2))"
```

Put the returned `salt` and `hash` under a username in
`dashboard_v2/credentials.json`, add a `role` (`viewer`, `analyst`, `l2`, or
`admin`), and delete the placeholder user. Never write the plaintext password to
a file.

## Generate a real webhook secret

Use a long random value from your own secret manager, for example:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Set it as `AEGIS_WEBHOOK_SECRET` in `conf/vars.env` (ignored) or the process
environment. Do not commit it.

## Safety notes

- Example IPs are RFC 5737 documentation ranges. They will not route.
- The example playbook requests a block action; without an authorized executor
  socket, SOAR records the failure and does not act.
- Example domains and hashes are inert test values.
