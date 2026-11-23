# CastleWatch

**Local-first AI threat intelligence for small organizations.**
CastleWatch watches the front gate (SSH honeypot, login attempts) *and* the rooms inside the castle (sensitive folders, canary files, shadow AI), then writes a plain-English daily security brief to the people who need it. Everything runs on the customer's own CPU and RAM with a ~1B-parameter local model. No logs leave the machine.

> Status: **design / outline only.** No implementation yet. See [docs/ROADMAP.md](docs/ROADMAP.md).

## Why

Small teams have no SOC and cannot afford one. Existing tools are either enterprise-priced or dump raw alerts nobody reads. CastleWatch does the boring parts deterministically (collect, baseline, score) and uses a small on-device LLM only for what it is good at: turning a short list of findings into a readable brief.

## What it does

| Layer | Purpose | Examples |
|---|---|---|
| **Front gate** | Detect outside attackers | Fake SSH on port 22 that logs usernames, passwords and IPs; optional extra decoy ports |
| **Inside the walls** | Detect insiders or intruders already in | Canary files and honey accounts, access auditing on guarded folders, unusual login times |
| **Shadow AI** | Detect unapproved or rogue AI | Local LLM runtimes (Ollama, llama.cpp, LM Studio, Atomic Chat), model files (`.gguf`, `.safetensors`), traffic to AI API domains |
| **Daily brief** | Make it readable | Local LLM summarizes pre-scored findings; emailed to chosen recipients |

## Design principles

1. **LLM is never in the hot path.** Rules and baselines decide what is suspicious. The model only writes the summary, once a day, so a slow CPU is fine.
2. **LLM has no actions.** Text out only. It cannot block, delete, run commands or call tools.
3. **Untrusted text stays untrusted.** Usernames, passwords and user-agents from attackers are quoted, truncated and escaped before they reach the model (prompt-injection defense).
4. **Local-first.** Logs and the model stay on the customer's machine. Email is the only outbound channel and is optional.
5. **Detect first, block never by default.** Auto-blocking is opt-in and off by default.
6. **Authorized use only.** Monitor only systems you own or are authorized to monitor, with a stated employee-monitoring policy where required.

## Architecture (summary)

```
 collectors ──► event store (SQLite) ──► rules + baselines ──► findings
   ssh honeypot                                                   │
   file/folder audit                                              ▼
   auth/system logs                              daily aggregator (short, quoted)
   process + port + net                                           │
   shadow-AI scanner                                              ▼
                                              local LLM (OpenAI-compatible endpoint)
                                                                  │
                                                                  ▼
                                                     brief ──► SMTP email + UI archive
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Settings UI: [docs/UI.md](docs/UI.md). Config schema: [docs/CONFIG.md](docs/CONFIG.md). Threats and limits: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Customization (via the local settings UI)

Users choose, without editing files:

- which **folders** are guarded and how heavily (Normal / High / Critical)
- which **ports** get honeypots and how aggressively to react (Log only / Alert / Alert now / Block, if enabled)
- which **canary files** to plant, with what names, and where
- which **email addresses** get the brief, at what time, and whether to send instant alerts
- on/off switches for every module (honeypot, folder audit, shadow-AI scan, instant alerts, auto-block)
- which **local model endpoint** to use, and the allowlist of approved AI tools

## Model

Default: Liquid AI **LFM3-1.7B** (4-bit GGUF, about 1 GB RAM), served locally through any OpenAI-compatible endpoint (Atomic Chat at `localhost:1337`, `llama-server`, Ollama or LM Studio). Swappable by config.

## Tech stack (planned)

Python 3.11+, `asyncssh` (honeypot), `watchdog`/`inotify`/`auditd` + Windows event logs (file audit), `psutil` (process/port scan), SQLite, FastAPI + HTMX (settings UI, localhost-only), `aiosmtplib` (email).

## License

Apache-2.0 (open core). A paid hosted/managed tier is planned; see roadmap.
