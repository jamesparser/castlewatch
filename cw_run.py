"""Hidden launcher used by the Startup shortcuts.

pythonw has no console, so anything the watcher prints is lost unless we capture it
here. This sets stdout/stderr to data/<role>.log and then runs castlewatch normally.
"""
from __future__ import annotations

import datetime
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
log = open(HERE / "data" / f"{role}.log", "a", encoding="utf-8", buffering=1)
sys.stdout = log
sys.stderr = log
print(f"[{datetime.datetime.now().isoformat()}] launcher start role={role}", flush=True)

sys.argv = [str(HERE / "castlewatch.py"), *ROLES[role]]
runpy.run_path(str(HERE / "castlewatch.py"), run_name="__main__")
