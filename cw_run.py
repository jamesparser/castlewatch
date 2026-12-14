"""Hidden launcher used by the Startup shortcuts.

pythonw has no console, so anything the watcher prints is lost unless we capture it
here. This sets stdout/stderr to data/<role>.log and then runs castlewatch normally.
"""
from __future__ import annotations

import datetime
import os
import pathlib
import runpy
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROLES = {
    "honeypot": ["honeypot", "--port", "2222"],
    "watch": ["watch", "--config", "config.yaml"],
    "egress": ["egress", "--config", "config.yaml"],
    "listen": ["listen", "--config", "config.yaml"],
}

role = sys.argv[1] if len(sys.argv) > 1 else ""
if role not in ROLES:
    raise SystemExit(f"usage: cw_run.py {{{','.join(ROLES)}}}")

(HERE / "data").mkdir(exist_ok=True)

# single instance per role: a second launcher (old castlewatch.vbs, double logon
# trigger, manual restart) exits instead of running a duplicate poller
_lock_path = HERE / "data" / f"{role}.lock"
_lock = open(_lock_path, "w", encoding="utf-8")
try:
    import msvcrt

    msvcrt.locking(_lock.fileno(), msvcrt.LK_NBLCK, 1)
except OSError:
    raise SystemExit(0)
_lock.write(str(os.getpid()))
_lock.flush()

log = open(HERE / "data" / f"{role}.log", "a", encoding="utf-8", buffering=1)
sys.stdout = log
sys.stderr = log
print(f"[{datetime.datetime.now().isoformat()}] launcher start role={role}", flush=True)

sys.argv = [str(HERE / "castlewatch.py"), *ROLES[role]]
runpy.run_path(str(HERE / "castlewatch.py"), run_name="__main__")
