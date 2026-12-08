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

## What it does not do yet

CastleWatch **observes and explains**. It does not block, quarantine or kill.
Nothing today stops a packet, stops a process, or closes a connection. Anyone who
reads "protects data from leaving" as an inline firewall is reading the road map,
not the code.

## The enforcement layer, when it is built

Shape of it, so the intent is on record:

1. **Block mode** for a confirmed `egress_beacon`: install a host firewall rule
   against that destination, on Windows as an outbound block rule and on Linux as
   an nftables rule, and record the rule id so it can be reverted. Additive and
   reversible, never a default-deny policy.
2. **Process quarantine** for `egress_newproc` from a suspicious path: suspend
   rather than kill first, because a killed process loses the forensic state that
   makes the brief useful.
3. **Allowlist with a learn window**: run in observe mode for a fixed period,
   then treat everything seen in that window as baseline. Without this, a laptop
   with a browser generates thousands of false "new destination" events.
4. **Two-key revert**: every enforcement action carries the event id that caused
   it, so an operator can undo the last one without guessing.

The reason block mode is not in v0 is the same reason the egress watcher needed a
fix on its first day: on a real host, "new" is the common case and "new and
malicious" is rare. Blocking before the baseline is learned takes the machine off
the network. Detection first, enforcement second, and the brief tells the operator
which one they are looking at.
