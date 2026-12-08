"""Enforcement tests: default off, allow lists, rate limit, and both modes.

No real firewall or process is touched: block_dest and kill_pid are replaced with
recorders, so the test proves the decision path rather than the OS call.
"""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(r"C:\Users\agnesagent\work\castlewatch")
spec = importlib.util.spec_from_file_location("cw", ROOT / "castlewatch.py")
cw = importlib.util.module_from_spec(spec)
sys.modules["cw"] = cw
spec.loader.exec_module(cw)

cw.DATA = ROOT / "data"
CALLS = {"block": [], "kill": []}
cw.block_dest = lambda ip: (CALLS["block"].append(ip) or True, "blocked")
cw.kill_pid = lambda pid: (CALLS["kill"].append(pid) or True, "killed")

FLOW = {"proc": "beacon.exe", "dest": "185.10.10.10", "port": 8443, "pid": "4242"}


def run(cfg, state=None):
    CALLS["block"].clear()
    CALLS["kill"].clear()
    state = state if state is not None else {"seen": {}, "procs": {}, "beacons": {}}
    cw._enforce(cfg, FLOW, "beacon", state)
    return CALLS["block"][:], CALLS["kill"][:], state


def cfg(**enforce):
    base = {"enabled": True, "mode": "block", "max_actions_per_hour": 3, "dry_run": False}
    base.update(enforce)
    return {"egress": {"enforce": base}}


# 1. Default install: nothing happens.
assert run({"egress": {}}) == ([], [], {"seen": {}, "procs": {}, "beacons": {}}), "disabled must be a no-op"
assert run({"egress": {"enforce": {"enabled": False}}})[0] == [], "enabled=false must be a no-op"

# 2. Block mode blocks the destination and not the process.
b, k, st = run(cfg())
assert b == ["185.10.10.10"] and k == [], (b, k)
assert len(st["actions"]) == 1

# 3. Kill mode kills the pid and adds no rule.
b, k, _ = run(cfg(mode="kill"))
assert b == [] and k == ["4242"], (b, k)

# 4. Both.
b, k, _ = run(cfg(mode="both"))
assert b == ["185.10.10.10"] and k == ["4242"], (b, k)

# 5. Allow lists win over everything.
assert run(cfg(allow_ips=["185.10.10.10"]))[0] == [], "allow_ips"
assert run(cfg(allow_procs=["beacon.exe"]))[1] == [], "allow_procs"

# 6. Rate limit: a third action in the hour is refused.
state = {"seen": {}, "procs": {}, "beacons": {}, "actions": [cw.time.time()] * 3}
b, k, _ = run(cfg(), state)
assert b == [] and k == [], "rate limit must hold"

# 7. Dry run records intent without touching the host.
b, k, st = run(cfg(dry_run=True))
assert b == [] and k == [] and len(st["actions"]) == 1, "dry run"

# 8. Only configured triggers fire.
CALLS["block"].clear()
cw._enforce(cfg(on=["newproc"]), FLOW, "beacon", {"seen": {}, "procs": {}, "beacons": {}})
assert CALLS["block"] == [], "on= filter"

print("PASS: 8 enforcement cases")
