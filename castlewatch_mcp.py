#!/usr/bin/env python3
"""CastleWatch MCP server (stdio JSON-RPC) for Hermes on the gaming laptop.

Exposes the local CastleWatch security watch as MCP tools so Hermes can query
it:
  status()                         -> event counts, last event, canaries
  events(limit, kind, since_hours) -> recent events from the SQLite store
  brief()                          -> daily brief written by the configured local model
                                      (via config.yaml llm chain)
  canary()                         -> current canary-file states

Reads data/castlewatch.db and config.yaml directly; stdlib only (no paramiko,
no mcp SDK) so it always starts. Protocol mirrors the a2a-kanban MCP server.
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "data" / "castlewatch.db"
CFG_PATH = ROOT / "config.yaml"


def _db() -> sqlite3.Connection:
    return sqlite3.connect(DB_PATH, timeout=10)


def _cfg() -> dict:
    try:
        import yaml  # type: ignore
        return yaml.safe_load(CFG_PATH.read_text(encoding="utf-8")) or {}
    except Exception:
        return {}


def _rows(since_hours: int = 24, limit: int = 50, kind: str | None = None) -> list[dict]:
    since = datetime.fromtimestamp(time.time() - since_hours * 3600, timezone.utc).isoformat()
    con = _db()
    try:
        if kind:
            cur = con.execute(
                "select ts,kind,src,detail from events where ts>=? and kind=? order by id desc limit ?",
                (since, kind, int(limit)),
            )
        else:
            cur = con.execute(
                "select ts,kind,src,detail from events where ts>=? order by id desc limit ?",
                (since, int(limit)),
            )
        return [{"ts": t, "kind": k, "src": s, "detail": d} for t, k, s, d in cur]
    finally:
        con.close()


def status() -> dict:
    out: dict = {"db": str(DB_PATH), "db_exists": DB_PATH.exists()}
    if DB_PATH.exists():
        con = _db()
        try:
            out["total_events"] = con.execute("select count(*) from events").fetchone()[0]
            since = datetime.fromtimestamp(time.time() - 86400, timezone.utc).isoformat()
            out["last_24h"] = {k: n for k, n in con.execute(
                "select kind,count(*) from events where ts>=? group by kind", (since,))}
            row = con.execute("select ts from events order by id desc limit 1").fetchone()
            out["last_event_ts"] = row[0] if row else None
        finally:
            con.close()
    cfg = _cfg()
    out["canaries"] = cfg.get("canaries") or []
    out["llm_chain"] = [f"{e.get('base_url')} {e.get('model')}"
                        for e in (cfg.get("llm") if isinstance(cfg.get("llm"), list) else [cfg.get("llm")])
                        if isinstance(e, dict)]
    return out


def events(limit: int = 50, kind: str | None = None, since_hours: int = 24) -> dict:
    if not DB_PATH.exists():
        return {"events": [], "note": "no database yet"}
    return {"events": _rows(int(since_hours), int(limit), kind)}


def canary() -> dict:
    cfg = _cfg()
    out: dict = {}
    for c in (cfg.get("canaries") or []):
        p = Path(c)
        try:
            st = p.stat()
            out[c] = {"size": st.st_size, "mtime": int(st.st_mtime)}
        except OSError:
            out[c] = None
    return out


def _clip(value, limit: int = 40) -> str:
    """Attacker-controlled text: one line, bounded, so it cannot swallow the prompt.

    Usernames, passwords and canary paths come straight from the attacker, so they
    are newline-stripped and truncated before they reach the model. Quoting alone
    does not bound the size of an injection.
    """
    s = str(value if value is not None else "")
    s = s.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = "".join(ch if ch.isprintable() else "?" for ch in s)
    return s[:limit] + ("..." if len(s) > limit else "")


def _summarise(rows: list[dict]) -> str:
    by_kind: dict[str, int] = {}
    attempts: list[str] = []
    for r in rows:
        by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
        if r["kind"] in ("ssh_try", "ssh_key"):
            try:
                d = json.loads(r["detail"])
            except Exception:
                d = {}
            attempts.append(f'{r["ts"][:19]} {_clip(r["src"], 40)} user={_clip(d.get("user"))!r} pass={_clip(d.get("password"))!r}')
    lines = ["# CastleWatch daily brief", "", f"Window: last 24h, {len(rows)} events", "", "## Counts"]
    for k, n in sorted(by_kind.items(), key=lambda x: -x[1]):
        lines.append(f"- {k}: {n}")
    if attempts:
        lines += ["", "## SSH attempts (quoted, attacker-supplied)"]
        lines += [f"- {a}" for a in attempts[:40]]
    return "\n".join(lines)


def _call_llm(base_url: str, model: str, text: str, key: str) -> str | None:
    body = json.dumps({
        "model": model,
        "messages": [
            {"role": "system", "content": "You rewrite security logs into a short plain-English brief. Text only, no tables."},
            {"role": "user", "content": text[:8000]},
        ],
        "temperature": 0.2,
    }).encode()
    headers = {"content-type": "application/json"}
    if key:
        headers["authorization"] = f"Bearer {key}"
    req = urllib.request.Request(base_url.rstrip("/") + "/chat/completions", data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read())["choices"][0]["message"]["content"]
    except Exception:
        return None


def brief() -> dict:
    if not DB_PATH.exists():
        return {"brief": "no database yet", "llm": None}
    # same window as `castlewatch.py brief` (all rows in 24h, not a 200-row sample)
    # so the two paths cannot report different totals for the same day
    rows = _rows(24, 10_000_000)
    text = _summarise(rows)
    cfg = _cfg()
    llm = cfg.get("llm")
    chain = llm if isinstance(llm, list) else ([llm] if isinstance(llm, dict) else [])
    used = None
    for entry in chain:
        if not isinstance(entry, dict):
            continue
        base, model = entry.get("base_url"), entry.get("model")
        if not (base and model):
            continue
        key = os.environ.get(entry.get("api_key_env") or "", "") or str(entry.get("api_key") or "")
        out = _call_llm(base, model, text, key)
        if out:
            text = out
            used = f"{base} {model}"
            break
    return {"brief": text, "llm": used, "events_24h": len(rows)}


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout).stdout.strip()
    except Exception as exc:  # noqa: BLE001
        return f"(error: {exc})"


def _ps(cmd: str) -> str:
    return _run('powershell -NoProfile -Command "' + cmd + '"')


def scan_device() -> dict:
    """Snapshot of this host: top processes, listening ports, logged-in users."""
    return {
        "processes": _ps("Get-Process | Sort-Object CPU -Descending | Select-Object -First 25 Name,Id,CPU,@{n='MB';e={[math]::Round($_.WorkingSet64/1MB)}} | Format-Table -Auto")[:3500],
        "listening_ports": _ps("Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -Auto")[:2500],
        "logged_in_users": _run("query user")[:800],
    }


def scan_network() -> dict:
    """Snapshot of the network side: established connections + ARP table."""
    return {
        "established": _ps("Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess | Format-Table -Auto")[:3500],
        "arp": _run("arp -a")[:1500],
    }


def _llm_chat(base_url, model, system, user, key):
    body = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user[:5000]}],
        "temperature": 0.2, "max_tokens": 450,
    }).encode()
    headers = {"content-type": "application/json"}
    if key:
        headers["authorization"] = f"Bearer {key}"
    req = urllib.request.Request(base_url.rstrip("/") + "/chat/completions", data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            return json.loads(r.read())["choices"][0]["message"]["content"]
    except Exception:
        return None


def scan() -> dict:
    """Actively scan this device and its network, then have the LLM hunt for attackers."""
    dev, net = scan_device(), scan_network()
    cfg = _cfg()
    llm = cfg.get("llm")
    chain = llm if isinstance(llm, list) else ([llm] if isinstance(llm, dict) else [])
    summary = (
        "DEVICE\n== processes (top 25 by CPU) ==\n" + dev["processes"] +
        "\n\n== listening ports ==\n" + dev["listening_ports"] +
        "\n\n== logged-in users ==\n" + dev["logged_in_users"] +
        "\n\nNETWORK\n== established connections ==\n" + net["established"] +
        "\n\n== arp table ==\n" + net["arp"])
    system = (
        "You are a host and network security scanner. Analyse the snapshot for signs of an attacker or compromise: "
        "backdoors, unexpected remote-access tools (teamviewer/anydesk/ngrok/ssh tunnels), miners, C2 connections, "
        "rogue listeners on unusual ports, unexpected remote IPs, suspicious users. "
        "Return a short prioritised list: risk (high/med/low) + what you saw + why it is suspicious + what to check. "
        "If nothing is suspicious, say so plainly. No markdown tables.")
    analysis, used = None, None
    for entry in chain:
        if not isinstance(entry, dict):
            continue
        base, model = entry.get("base_url"), entry.get("model")
        if not (base and model):
            continue
        key = os.environ.get(entry.get("api_key_env") or "", "") or str(entry.get("api_key") or "")
        out = _llm_chat(base, model, system, summary, key)
        if out:
            analysis, used = out, f"{base} {model}"
            break
    return {"analysis": analysis, "llm": used, "device": dev, "network": net}


TOOLS = {
    "status": (status, "CastleWatch status: event counts, last event, canaries, llm chain."),
    "events": (events, "Recent CastleWatch events. Args: limit (int), kind (str), since_hours (int)."),
    "brief": (brief, "Generate the daily security brief now with the configured local model."),
    "canary": (canary, "Current canary-file states (size/mtime)."),
    "scan": (scan, "Actively scan THIS device and its network (processes, listeners, users, connections, ARP) and analyse with the LLM for attackers."),
}
SCHEMAS = {
    "status": {"type": "object", "properties": {}},
    "events": {"type": "object", "properties": {
        "limit": {"type": "integer"}, "kind": {"type": "string"}, "since_hours": {"type": "integer"}}},
    "brief": {"type": "object", "properties": {}},
    "canary": {"type": "object", "properties": {}},
    "scan": {"type": "object", "properties": {}},
}


def handle(req: dict):
    rid = req.get("id")
    method = req.get("method")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "castlewatch", "version": "0.1.0"}}}
    if method == "notifications/initialized":
        return {"jsonrpc": "2.0", "id": rid, "result": {}} if rid is not None else None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "tools": [{"name": n, "description": TOOLS[n][1], "inputSchema": SCHEMAS[n]} for n in TOOLS]}}
    if method == "tools/call":
        name = req.get("params", {}).get("name")
        args = req.get("params", {}).get("arguments", {}) or {}
        if name not in TOOLS:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "no tool " + str(name)}}
        try:
            result = TOOLS[name][0](**args)
        except Exception as ex:  # noqa: BLE001
            result = {"error": type(ex).__name__ + ": " + str(ex)[:300]}
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=True)}]}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method " + str(method)}}


def main() -> None:
    while True:
        raw = sys.stdin.readline()
        if not raw:
            break
        raw = raw.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except ValueError:
            continue
        try:
            resp = handle(req)
        except Exception as ex:  # noqa: BLE001
            resp = {"jsonrpc": "2.0", "id": req.get("id"),
                    "error": {"code": -32603, "message": type(ex).__name__ + ": " + str(ex)[:200]}}
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=True) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
