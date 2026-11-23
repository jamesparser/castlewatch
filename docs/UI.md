# Settings UI

Local web app on `127.0.0.1:8742` (never `0.0.0.0` by default). Password-protected, set on first run. Remote access only via the user's own VPN/SSH tunnel.

## Screens

1. **Dashboard**: status of each module (on/off, last event), today's findings by severity, latest brief, "send test brief" button.
2. **Guarded folders**: add a folder (picker or path), set level **Normal / High / Critical**, choose events to watch (open, modify, copy, delete), set allowed users and allowed hours. Preview of how many files are covered.
3. **Honeypots**: toggle SSH honeypot (port 22 default), add decoy ports, per-port reaction level: **Log only / Alert in daily brief / Alert immediately / Block IP** (block needs a global opt-in). Shows detected conflict if real sshd is on the port.
4. **Canary files**: pick locations and bait names from templates (`passwords.xlsx`, `HR_salaries.docx`, `backup_keys.txt`, `wallet_seed.txt`), generate realistic decoys, list planted canaries and their hit history.
5. **Shadow AI**: toggle scanner, edit approved-tools allowlist, edit watched AI domains and ports, choose reaction level.
6. **Email and schedule**: recipients (multiple), SMTP settings, brief time and timezone, instant-alert recipients, quiet hours, "send test email".
7. **Model**: endpoint URL, model name, test connection, fallback to template brief on/off.
8. **Briefs and events**: archive of past briefs, searchable event log, export CSV/JSON.
9. **Allowlists**: trusted IPs/users (e.g. own scanners, backup jobs) to suppress noise.

## UX rules

- Every module has a plain-language description and an on/off switch.
- Risky options (auto-block, account disable) sit behind a confirm dialog and are off by default.
- Changes validate against the schema before saving and hot-reload without restart.
- First-run wizard: pick folders, set email, send test, enable honeypot.
