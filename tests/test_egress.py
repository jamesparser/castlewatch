"""Deterministic test of the egress signals, in a throwaway DB."""
import importlib.util
import json
import sqlite3
import sys
import tempfile
from pathlib import Path

P = r"C:\Users\agnesagent\work\castlewatch\castlewatch.py"
spec = importlib.util.spec_from_file_location("cw", P)
m = importlib.util.module_from_spec(spec)
sys.modules["cw"] = m
spec.loader.exec_module(m)

tmp = Path(tempfile.mkdtemp(prefix="cw_egress_"))
m.DATA = tmp
m.DB_PATH = tmp / "test.db"
m.EGRESS_STATE = tmp / "egress_state.json"

fake = [{"proc": "beacon.exe", "pid": "4242", "dest": "185.10.10.10", "port": 8443, "state": "ESTABLISHED"}]
m._save_egress_state = lambda s: m.EGRESS_STATE.write_text(json.dumps(s), encoding="utf-8")

cfg = {"egress": {"ignore_ports": [443], "ignore_procs": ["chrome.exe"]}}
state = m._load_egress_state()
emitted = []
# A beacon is a reconnect pattern: present, gone, present, gone at a steady
# cadence. A socket that stays open every tick is a connection, not a beacon.
ticks = [1000.0, 1060.0, 1120.0, 1180.0, 1240.0, 1300.0, 1360.0, 1420.0, 1480.0, 1540.0]
for i, t in enumerate(ticks):
    m.egress_flows = (lambda: list(fake)) if i % 2 == 0 else (lambda: [])
    n = m.egress_tick(state, cfg, now=t)
    emitted.append((i, n, len(state["seen"]), len(state["beacons"])))

con = sqlite3.connect(m.DB_PATH)
kinds = [r[0] for r in con.execute("select kind from events order by id")]
beacon = con.execute("select detail from events where kind='egress_beacon'").fetchone()
con.close()

print("ticks (i, emitted, seen_keys, beacons):", emitted)
print("event kinds:", kinds)
print("beacon detail:", beacon[0] if beacon else None)
assert "egress_new" in kinds, "first-seen signal missing"
assert "egress_newproc" in kinds, "new-process signal missing"
assert "egress_beacon" in kinds, "beacon signal missing"
assert "every_s" in (beacon[0] if beacon else ""), "beacon interval not recorded"

# A 443 flow must be ignored by config.
m.egress_flows = lambda: [{"proc": "beacon.exe", "pid": "1", "dest": "1.2.3.4", "port": 443, "state": "ESTABLISHED"}]
before = len(state["seen"])
m.egress_tick(state, cfg, now=1400.0)
print("ignored-port added keys:", len(state["seen"]) - before)
assert len(state["seen"]) == before, "ignore_ports not honoured"
print("PASS")
