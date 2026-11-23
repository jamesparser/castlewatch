# Config

See `config/config.example.yaml`. Rules:

- Secrets (SMTP password) come from environment variables or the OS keychain, never stored in the YAML.
- Config is validated against a JSON Schema (generated from pydantic models). Invalid config refuses to load and keeps the last good one.
- The UI is the primary editor; the file is the source of truth and is safe to hand-edit and version.
- Reaction levels: `log_only` < `alert_in_brief` < `alert_now` < `block`.
- Folder levels change baselines and sensitivity: `normal` (brief only), `high` (any off-hours or new-user access is a finding), `critical` (any access outside allowed users/hours is an instant alert).
