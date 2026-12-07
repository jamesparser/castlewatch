#!/usr/bin/env python3
"""CastleWatch alert delivery: email (SMTP) and Telegram. Reads config.yaml.

Usage:
  python notify.py                 # send the latest brief file
  python notify.py --brief         # generate a fresh brief first, then send
  python notify.py --text "hello"  # send arbitrary text

Config (all optional; alerts are off unless enabled):

  alerts:
    email:
      enabled: true
      smtp_host: smtp.example.com
      smtp_port: 587
      smtp_user: alerts@example.com
      smtp_password_env: CASTLEWATCH_SMTP_PASSWORD   # never store the password in YAML
      from: alerts@example.com
      to: [security@example.com]
    telegram:
      enabled: true
      bot_token_env: CASTLEWATCH_TELEGRAM_TOKEN     # from @BotFather
      chat_id: "123456789"                           # your chat/user id
"""
from __future__ import annotations

import argparse
import os
import smtplib
import sys
import urllib.parse
import urllib.request
from email.mime.text import MIMEText
from pathlib import Path

try:
    import yaml
except Exception:  # noqa: BLE001
    yaml = None

ROOT = Path(__file__).resolve().parent
CFG = ROOT / "config.yaml"


def load_cfg() -> dict:
    if yaml is None or not CFG.exists():
        return {}
    try:
        return yaml.safe_load(CFG.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        return {}


def _secret(entry: dict, env_key: str, inline_key: str) -> str:
    env = entry.get(env_key) or ""
    return os.environ.get(env, "") if env else str(entry.get(inline_key) or "")


def send_email(cfg: dict, subject: str, body: str) -> str:
    e = (cfg.get("alerts") or {}).get("email") or {}
    if not e.get("enabled"):
        return "email disabled"
    host, port = e.get("smtp_host"), int(e.get("smtp_port") or 587)
    user = e.get("smtp_user") or ""
    pw = _secret(e, "smtp_password_env", "smtp_password")
    from_addr = e.get("from") or user
    to = e.get("to") or []
    if not (host and to):
        return "email not configured"
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = ", ".join(to)
    with smtplib.SMTP(host, port, timeout=30) as s:
        # StartTLS by default, but allow smtp_starttls: false for relays that take
        # plain SMTP on a trusted local port (and for local test sinks).
        if bool(e.get("smtp_starttls", True)):
            s.starttls()
        if user:
            s.login(user, pw)
        s.send_message(msg)
    return f"email sent to {len(to)} recipient(s)"


def send_telegram(cfg: dict, text: str) -> str:
    t = (cfg.get("alerts") or {}).get("telegram") or {}
    if not t.get("enabled"):
        return "telegram disabled"
    token = _secret(t, "bot_token_env", "bot_token")
    chat = t.get("chat_id")
    if not (token and chat):
        return "telegram not configured"
    data = urllib.parse.urlencode({"chat_id": chat, "text": text[:4000]}).encode()
    req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data)
    urllib.request.urlopen(req, timeout=30).read()
    return "telegram sent"


def latest_brief() -> str:
    files = sorted((ROOT / "data").glob("brief-*.md"))
    return files[-1].read_text(encoding="utf-8") if files else "(no brief yet)"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--brief", action="store_true", help="generate a fresh brief first")
    ap.add_argument("--text")
    a = ap.parse_args()
    cfg = load_cfg()
    if a.text:
        text = a.text
    else:
        if a.brief:
            sys.path.insert(0, str(ROOT))
            import importlib
            cw = importlib.import_module("castlewatch")
            cw.brief(cfg)
        text = latest_brief()
    print(send_email(cfg, "CastleWatch daily brief", text))
    print(send_telegram(cfg, text))


if __name__ == "__main__":
    main()
