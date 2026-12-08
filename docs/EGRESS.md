# Inside-out: what CastleWatch does about data leaving

CastleWatch has two halves. The first half watches the door: SSH honeypot, port
tripwires, canary files. The second half watches the hallway, which is the part
people miss. An intruder who gets in usually has to talk back out, and an agent
that trusts what it finds usually executes something. Both of those are visible.

## What ships today: detection, not prevention

Three signals come from `egress_flows()`, which reads the host's own connection
table (`netstat -ano -p tcp` on Windows, `ss -tunpH` elsewhere). Accepted inbound
sockets are excluded by first collecting the listening ports, so a busy local web
server does not drown the log.

| Event | Meaning | Why it matters |
| --- | --- | --- |
| `egress_new` | A process reaches a destination it has never used before | First contact is the signal; volume is not |
| `egress_beacon` | The same process, destination and port reappear on a regular interval with low jitter | C2 shape. Survives the attacker changing hostnames |
| `egress_newproc` | A process that never had egress before opens a connection | New code running on the host |

The fourth signal comes from the bait:

| Event | Meaning | Why it matters |
| --- | --- | --- |
| `canary_exec` | A planted trap file was executed, and it phoned home | Proves execution, not just modification. A content canary can never show this |

Bait is ordinary-looking material an intruder or an agent will grab and run: a
backup script, a restore script, a deploy hook, and a `.env` with plausible
credentials. Each carries one silent callback line and no payload, so the only
thing it can do is prove that it ran and tell us which file and which client.

`canary_exec` and `egress_new` are independent views of the same act, which is
why they are worth having together: the trap reports the execution, and the
egress watcher reports the network flow even if the trap file was altered first.

## Enforcement: available, off by default

`egress.enforce` turns detection into action. It ships disabled, so an install
that never touches the config behaves exactly as before: observe, record, explain.

```yaml
egress:
  enforce:
    enabled: false         # true = act on confirmed signals
    mode: block            # block | kill | both
    on: [beacon]           # only a confirmed beacon may trigger action
    max_actions_per_hour: 3
    dry_run: false         # true = record the decision, touch nothing
    allow_ips: []
    allow_procs: [chrome.exe, sshd, systemd-resolved]
```

Safety rails, in the order they are checked: allow-listed addresses and processes
always win; only the configured triggers fire; the hourly cap is a hard stop; and
every action is recorded as `egress_blocked`, `egress_killed`,
`egress_enforce_dry` or `egress_enforce_failed` with the rule name, pid and mode.
Block rules are named `CW-BLOCK-<ip>` and `castlewatch.py unblock --all` reverts
them, so nothing accumulates silently.

Verified two ways. Eight unit cases cover disabled, block, kill, both, allow
lists, the cap, dry run and the trigger filter. A live test spawned a process
holding a LAN connection, watched a 7.6s beacon with 0.0 jitter appear, and the
enforcer killed that process 1 second later while an innocent listener on the same
host kept serving.

Why it ships off, and why `on` defaults to beacon only: on a real host "new" is
the common case and "new and malicious" is rare. A browser alone produces
thousands of `egress_new` events a day, so acting on those would cut the machine
off the network. A beacon at a steady interval with low jitter is the one signal
that is cheap to confirm and expensive to fake by accident. Turn on `newproc` once
you know the host's baseline.
