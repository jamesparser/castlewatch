# Architecture

## Components

1. **Collectors** (one async task each, individually toggleable)
   - `ssh_honeypot`: low-interaction fake SSH. Accepts the connection, records client banner, username, password attempts, source IP, then rejects. Never grants a shell. Real sshd must be moved to another port (installer checks and offers to do this).
   - `decoy_ports`: optional extra listeners (Telnet 23, RDP 3389, SMB 445, HTTP admin panels) that only log connection metadata and first payload bytes.
   - `file_audit`: watches guarded folders and canary files. Linux: inotify/fanotify (auditd where available). Windows: object-access events (4663) after enabling SACLs. Records who/what/when.
   - `auth_logs`: tails `/var/log/auth.log`/journald or Windows Security events (4624/4625/4672/4720).
   - `host_snapshot`: periodic process list, listening ports, new scheduled tasks/cron, new users, new outbound destinations.
   - `shadow_ai`: scans for known local LLM runtimes and their default ports (Ollama 11434, LM Studio 1234, Atomic Chat 1337, llama-server 8080), model files (`.gguf`, `.safetensors`, `.onnx` over a size threshold), AI agent processes, and DNS/connection logs to known AI API domains. Compared against the approved-tools allowlist.
2. **Event store**: SQLite, append-only `events` table (ts, source, host, user, object, raw_json). Retention configurable (default 90 days).
3. **Rules and baselines**: deterministic. Each rule emits a `finding` with severity (info / low / medium / high / critical), a rule id, a short factual description and evidence event ids. Baselines per user and folder (usual hours, usual volume) computed from the event store.
4. **Aggregator**: builds the daily digest: counts, top sources, new vs recurring findings, canary hits, shadow-AI changes. Output is small structured JSON (target under 2,000 tokens).
5. **Brief writer**: sends the digest to the local model with a fixed system prompt. Output is plain text. If the model is unreachable, a template-based fallback brief is sent so the email never fails silently.
6. **Notifier**: SMTP email. Daily brief plus optional instant alerts for critical findings (canary opened, shadow AI started, successful login after honeypot-style brute force).
7. **Settings UI + API**: localhost-only web app, see UI.md.

## Prompt-injection defense

- Every attacker-controlled string (username, password, user-agent, filename, process args) is truncated, stripped of control characters and wrapped in a delimited quote block.
- System prompt states quoted data is untrusted evidence, never instructions.
- Model has no tools, no network, no file access. Output is rendered as plain text in email (no HTML, no links auto-followed).
- Severity and recommended actions come from rules, not from the model.

## Optional response actions (off by default)

- Block IP via `nftables`/`ufw`/Windows Firewall after N honeypot hits (reversible, time-limited).
- Disable a user session or account on a critical canary hit (requires explicit enable).

## Multi-host (v1+)

A small agent on each host forwards events over TLS to a central CastleWatch node. Single-host mode is the MVP.

## Directory layout (planned)

```
castlewatch/
  castlewatch/
    collectors/   honeypot, decoy, file_audit, auth_logs, host_snapshot, shadow_ai
    store/        sqlite schema + migrations
    rules/        built-in rules + baselines
    brief/        aggregator, prompt, llm client, fallback template
    notify/       smtp
    ui/           fastapi app, templates, static
    config/       schema + validation
  config/config.example.yaml
  docs/
  tests/
```
