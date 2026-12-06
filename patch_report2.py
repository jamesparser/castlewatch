import pathlib, re

p = pathlib.Path("/path/to/hack_daily_report.py")
src = p.read_text()

FLEET = '''    try:
        fleet = jload("/path/to/castlewatch_fleet.json") or {}
        for host in ("laptop", "googlevps"):
            ev = fleet.get(host) or []
            errs = [e for e in ev if e.get("kind") == "error"]
            hits = [e for e in ev if e.get("kind") in ("ssh_try", "ssh_key", "canary_touch", "port_change")]
            line = f"{host}: {len(ev)} events"
            if hits:
                line += f", {len(hits)} notable"
            if errs:
                line += f", unreachable ({errs[0].get('detail','')[:60]})"
            L.append(line)
            for e in hits[:4]:
                L.append(f"  {e.get('kind')} {e.get('src')} {str(e.get('detail'))[:80]}")
    except Exception as exc:  # noqa: BLE001
        L.append(f"fleet data unavailable: {type(exc).__name__}")

'''

if "fleet data unavailable" not in src:
    marker = '        if kind in ("ssh_try", "ssh_key", "canary_touch", "port_change"):\n            L.append(f"  {kind} {src} {detail[:90]}")\n'
    assert marker in src, "anchor not found"
    src = src.replace(marker, marker + FLEET, 1)

p.write_text(src)
print("fleet block:", "fleet data unavailable" in src)
