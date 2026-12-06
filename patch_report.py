import re, pathlib

p = pathlib.Path("/path/to/hack_daily_report.py")
src = p.read_text()

FUNC = '''
def sec_castlewatch(L):
    import sqlite3
    L.append("== CASTLEWATCH ==")
    db = "/opt/castlewatch/data/castlewatch.db"
    if not os.path.exists(db):
        L.append("castlewatch: no database yet")
        L.append("")
        return
    con = sqlite3.connect(db, timeout=15)
    since = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 86400))
    rows = list(con.execute(
        "select kind, src, detail from events where ts >= ? order by id desc", (since,)))
    con.close()
    counts = {}
    for kind, _src, _d in rows:
        counts[kind] = counts.get(kind, 0) + 1
    if counts:
        L.append("events 24h: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    else:
        L.append("events 24h: none")
    for kind, src, detail in rows[:12]:
        if kind in ("ssh_try", "ssh_key", "canary_touch", "port_change"):
            L.append(f"  {kind} {src} {detail[:90]}")
    L.append("")

'''

if "def sec_castlewatch" not in src:
    src = src.replace("\ndef send_email(", FUNC + "\ndef send_email(", 1)
if "sec_castlewatch" not in re.search(r"for fn in \(([^)]*)\)", src).group(1):
    src = re.sub(r"for fn in \(([^)]*)\)", lambda m: "for fn in (" + m.group(1) + ", sec_castlewatch)", src, count=1)

p.write_text(src)
print("patched, has func:", "def sec_castlewatch" in src, "| in loop:", "sec_castlewatch)" in src)
