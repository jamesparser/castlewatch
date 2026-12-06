# CastleWatch — customer setup guide

CastleWatch is a local-first security watch for a small organisation. It runs on
the machine it protects, keeps logs on that machine, and writes a plain-English
daily brief. Nothing leaves the box except the brief you choose to email or
message.

## What it monitors

| Module | What it watches | What it records |
|---|---|---|
| **SSH honeypot** | A fake SSH service on a decoy port (default `2222`) | every username / password pair an attacker tries, the client banner, source IP, timestamp |
| **Port tripwire** | chosen `host:port` pairs on your own machines | open/closed transitions, so an unexpected new listener shows up |
| **Canary files** | files named like `passwords.txt` | size/mtime changes, i.e. anyone reading or touching the bait |
| **Shadow AI** (planned) | local LLM runtimes, `.gguf`/`.safetensors` files, AI API traffic | unapproved AI use on the box |
| **Daily brief** | the collected events | a short plain-English summary, written by an OpenAI-compatible model |

## Install

```bash
pip install paramiko pyyaml            # honeypot + yaml config
cp config.runtime.example.yaml config.yaml
# edit config.yaml: hosts, ports, canaries, llm, alerts
```

## Run it 24/7

The honeypot and watch loop are long-running processes, so they need to start at
boot and restart if they die. Pick one:

**Linux (systemd)** — create `/etc/systemd/system/castlewatch-honeypot.service`:

```ini
[Unit]
Description=CastleWatch honeypot
After=network.target
[Service]
WorkingDirectory=/opt/castlewatch
ExecStart=/usr/bin/python3 castlewatch.py honeypot --port 2222
Restart=always
[Install]
WantedBy=multi-user.target
```

Repeat for `castlewatch watch --config config.yaml`, then `systemctl enable --now`
both.

**Windows (scheduled task, run at logon, restart on failure)** — one-liner in an
admin PowerShell:

```powershell
$py = "C:\path\to\python.exe"; $dir = "C:\castlewatch"
$s = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName CastleWatch-Honeypot -Action (New-ScheduledTaskAction -Execute $py -Argument "castlewatch.py honeypot --port 2222" -WorkingDirectory $dir) -Trigger (New-ScheduledTaskTrigger -AtLogOn) -Settings $s
```

Repeat for the watch task. (If you cannot elevate, a `.vbs` starter in
`shell:startup` works too, but the scheduled task is the robust option.)

## The MCP (how it secures your system)

`castlewatch_mcp.py` is a stdio Model Context Protocol server. It does not
change anything on the box; it lets an AI agent **read** what CastleWatch is
seeing so the agent can reason about your security. The model is never in the
hot path and never gets to run commands, so a compromised or hallucinating model
cannot act on your machine.

Register it with your agent (Hermes / Claude / any MCP client):

```json
{
  "mcpServers": {
    "castlewatch": {
      "command": "python",
      "args": ["/opt/castlewatch/castlewatch_mcp.py"]
    }
  }
}
```

Tools it exposes:

| Tool | Returns |
|---|---|
| `status` | event totals, last event, canaries, active model chain |
| `events(limit, kind, since_hours)` | recent events from the SQLite store |
| `brief` | generate the daily brief now, via the configured model |
| `scan` | actively scan this device and network (processes, listeners, users, connections, ARP) and have the LLM hunt for attackers |
| `canary` | current canary-file states (size/mtime) |

So an agent can ask "what hit the honeypot in the last 24h?", "did anyone touch
the canary?", "write me the brief", and act on the answer.

## Alerts: email and Telegram

Alerts are off by default. Turn them on in `config.yaml`:

```yaml
alerts:
  email:
    enabled: true
    smtp_host: smtp.gmail.com
    smtp_port: 587
    smtp_user: you@example.com
    smtp_password_env: CASTLEWATCH_SMTP_PASSWORD   # app password, never in YAML
    from: you@example.com
    to: [security@example.com]
  telegram:
    enabled: true
    bot_token_env: CASTLEWATCH_TELEGRAM_TOKEN     # from @BotFather
    chat_id: "123456789"                           # your user/chat id
```

Put the secrets in the environment (or your OS keychain), then deliver the brief:

```bash
python notify.py --brief     # generate a fresh brief, then email + Telegram it
python notify.py             # send the latest brief file
```

## Daily report: cron (yes) or a skill

The **scanning** never needs a cron — the honeypot and watch loop already run
continuously. What needs scheduling is the **daily brief + delivery**. Add one
cron/scheduled job:

```cron
# every day at 08:00, generate and deliver the brief
0 8 * * *  cd /opt/castlewatch && /usr/bin/python3 notify.py --brief >> data/notify.log 2>&1
```

On Windows use a daily scheduled task with the same command. If you run a Hermes
agent, you can instead wrap the same command in a Hermes skill/cron so the agent
pushes the brief into your chat — but the plain cron above is the baseline every
customer can use.

## Security notes

- Run the honeypot on a non-standard port, or move the real `sshd` to another
  port, so the decoy never blocks real SSH.
- The LLM writes text only. It cannot block, delete, run commands or call tools.
- Attacker-supplied strings (usernames, passwords, banners) are quoted and
  truncated before they reach the model, so they cannot inject instructions.
- Authorized use only: monitor machines you own or are authorized to monitor.
