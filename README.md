# CastleWatch

**Local-first AI threat intelligence for small organizations.**
CastleWatch watches the front gate (SSH honeypot, login attempts) *and* the rooms inside the castle (sensitive folders, canary files, shadow AI), then writes a plain-English daily security brief to the people who need it. Everything runs on the customer's own CPU and RAM with a ~1B-parameter local model. No logs leave the machine.

> Status: **v0 implemented** in this repo: a working CLI (fake-SSH honeypot, port and canary tripwires, SQLite event store, daily brief written by an OpenAI-compatible model) plus a stdio MCP server (`castlewatch_mcp.py`) exposing `status`, `events`, `brief` and `canary` to an agent. See [docs/ROADMAP.md](docs/ROADMAP.md) for the path to the full product.

**Demo video (2 min 11 s):** https://youtu.be/NgWUuulXvfM — a real run: honeypot capture, canary and port trips, a brief written by LFM3-1.7B on the same machine, email delivery, and an MCP client querying `status` / `events` / `brief`. Settings currently live in `config.yaml`; a settings UI is planned. Model comparison and prompt-injection results are in [docs/EVAL-NOTES.md](docs/EVAL-NOTES.md).

## Why

Small teams have no SOC and cannot afford one. Existing tools are either enterprise-priced or dump raw alerts nobody reads. CastleWatch does the boring parts deterministically (collect, baseline, score) and uses a small on-device LLM only for what it is good at: turning a short list of findings into a readable brief.

## What it does

| Layer | Purpose | Examples |
|---|---|---|
| **Front gate** | Detect outside attackers | Fake SSH on port 22 that logs usernames, passwords and IPs; optional extra decoy ports |
| **Inside the walls** | Detect insiders or intruders already in | Canary files and honey accounts, access auditing on guarded folders, unusual login times |
| **Way out** | Detect something already in talking home | New outbound destinations, regular-interval beacons (the C2 shape), processes that were never seen before opening connections. [Details](docs/EGRESS.md) |
| **Bait** | Prove a file was executed, not just changed | Honeytoken scripts and `.env` files that ping a local listener when run; records source address and user agent, and the egress watcher confirms the callback |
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

For production, use the standard release build of the model rather than a fine-tuned variant. A variant that strips the model's own refusal behaviour removes one more layer that an injected instruction has to get past; the standard build still refuses, and the rules already keep the model away from anything it could act on.

## Quick start (v0)

```bash
pip install paramiko pyyaml
cp config.runtime.example.yaml config.yaml   # then edit hosts/ports/canaries/llm
python castlewatch.py honeypot --port 2222             # fake SSH gate
python castlewatch.py watch --config config.yaml       # port + canary tripwires
python castlewatch.py egress --config config.yaml      # outbound: new dests, beacons, new procs
python castlewatch.py bait --config config.yaml        # plant honeytokens with a callback
python castlewatch.py listen --config config.yaml      # record executions as canary_exec
python castlewatch.py brief --config config.yaml       # daily brief
```

## MCP server (agent integration)

`castlewatch_mcp.py` is a stdio MCP server that lets an AI agent *read* what CastleWatch sees, so the agent can reason about your security without ever changing the box (the model has no actions). Tools: `status` (event totals, last event, canaries, active model chain), `events(limit, kind, since_hours)` (recent events from SQLite), `brief` (generate the daily brief now), `canary` (current canary-file states), `scan` (actively scan this device and its network — processes, listeners, users, connections, ARP — and have the LLM hunt for attackers). Register it with your MCP client (command `python`, args `["castlewatch_mcp.py"]`). The brief is written by whichever OpenAI-compatible model `config.yaml` lists first, so the same watch can use any local or self-hosted model you run.

## Alerts (email + Telegram)

Turn on delivery in `config.yaml` under `alerts` (secrets stay in env vars, never the YAML). `python notify.py --brief` generates a fresh brief and emails it / sends it to Telegram; `python notify.py` sends the latest brief file. See [docs/CUSTOMER-SETUP.md](docs/CUSTOMER-SETUP.md) for the exact config.

## Customer setup

A step-by-step deployment guide (install, run 24/7, MCP registration, email/Telegram alerts, and the daily-report cron) lives in [docs/CUSTOMER-SETUP.md](docs/CUSTOMER-SETUP.md).

## Tech stack

**v0 (this repo):** Python 3.11+, `paramiko` (SSH honeypot), `sqlite3` (event
store), stdlib `urllib` (model call), `pyyaml` (config). The MCP server is
stdlib-only.

**Planned (M2+):** `watchdog`/`inotify`/`auditd` plus Windows event logs (file
audit), `psutil` (process/port scan), FastAPI + HTMX (settings UI), and
`aiosmtplib` (email).

## License

Apache-2.0 (open core). A paid hosted/managed tier is planned; see roadmap.
