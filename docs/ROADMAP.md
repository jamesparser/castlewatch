# Roadmap

## M0: outline (this repo)
Docs, config schema, UI design.

## M1: MVP (single Linux host)
- SSH honeypot with credential logging
- auth log collector, SQLite event store
- 8 to 10 deterministic rules, aggregator
- Brief writer against a local OpenAI-compatible endpoint, template fallback
- SMTP daily brief
- Minimal settings UI: email, honeypot ports, guarded folders, module toggles

## M2: inside the walls
- File audit and canary files, baselines per user/folder
- Shadow-AI scanner
- Instant alerts, allowlists, brief archive

## M3: hardening and Windows
- Windows event collectors, packaging (AppImage/MSI/Docker), signed releases
- Tamper evidence, heartbeat, retention tooling
- Prompt-injection test suite and red/blue evaluation harness (isolated lab, own machines only)

## M4: multi-host and product
- Lightweight agents + central node over TLS
- Optional opt-in blocking integrations (nftables/ufw/Windows Firewall)
- Open-core: free self-hosted core; paid managed/hosted tier, support and fleet dashboard

## Evaluation plan
Lab of honeypot + detector hosts. A separate attacker tool runs scripted, authorized scenarios against the lab only. Metrics: detection rate, time to brief, false-positive rate, brief accuracy vs ground truth.
