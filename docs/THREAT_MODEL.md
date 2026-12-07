# Threat model and limits

## In scope
- Internet scanners and brute-force against SSH and common services.
- A compromised or malicious insider browsing or copying guarded data.
- An attacker already inside probing for credentials and documents (canaries).
- Unapproved local or cloud AI tools, and autonomous agents running on hosts.

## Out of scope (for now)
- Network-wide packet inspection without agents or a mirror port.
- Malware reverse-engineering or full EDR replacement.
- Preventing attacks. CastleWatch detects and reports; blocking is opt-in and minimal.

## Known risks and mitigations
| Risk | Mitigation |
|---|---|
| Prompt injection via attacker-controlled log strings | Quote/truncate/escape to 40 chars per field, newlines stripped; system prompt marks the log untrusted; model has no tools; severity from rules |
| Small model hallucination | Model only rewrites structured findings; brief shows evidence ids; fallback template |
| Honeypot becomes an attack surface | Low-interaction only, no shell, runs unprivileged, rate-limited, resource-capped |
| False positives annoy users | Baselines, allowlists, severity tiers, daily digest by default |
| Employee-privacy concerns | Policy/consent notice, metadata-only logging (no file contents), configurable retention |
| Attacker disables the monitor | Heartbeat check in the brief; alert if collectors stop; tamper-evident event hashing (roadmap) |
