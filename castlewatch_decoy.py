#!/usr/bin/env python3
"""CastleWatch decoy HTTP surface: credential and API-key harvesting.

Boss decision 2026-12-22: the point of this trap is NOT to burn an attacking
agent's tokens (no PoW, no tarpit, no slow responses). It exists to make
scanners, rogue agents and credential stuffers hand over whatever they have:
API keys, bearer tokens, basic-auth pairs, vault tokens, cookies, cloud
metadata credentials. Every credential is stored in full in the SQLite
`creds` table and summarised in `events` as kind=cred_capture.

Routes mimic services agents and scanners love to probe:
  /v1/models, /v1/chat/completions, /v1/embeddings  (OpenAI-compatible gateway)
  /.env, /config.json, /api/.env, /backend/.env     (leaked env files)
  /latest/meta-data/iam/security-credentials/...    (EC2 metadata / IAM creds)
  /v1/secret/data/<path>                            (HashiCorp Vault)
  /api/v1/namespaces/default/secrets                (Kubernetes API)
  /v1/auth/token                                    (Docker registry)
  /mcp                                              (MCP JSON-RPC)
Every route answers 401 with an auth hint when no credential is supplied, so
the caller tries harder. Credentials handed to any route are captured even
when the route answers 200.

Run:  python castlewatch_decoy.py --host 127.0.0.1 --port 8787
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
DATA.mkdir(exist_ok=True)
DB_PATH = DATA / "castlewatch.db"
DECOY_NAME = "node0-gateway"
DECOY_VERSION = "1.4.2"

# Values planted in the leaked-env / IMDS routes. They are honeytokens: fake,
# recognisable by the CW marker, registered in data/decoy_tokens.json with
# the route that served them. If one turns up in a real API call later, the
# holder got it from this decoy.
def _decoy_tokens() -> dict[str, str]:
    return {
        "OPENAI_API_KEY": "sk-proj-cw-decoy-4f1c9a2e7b3d8f60a1c4e9d2b7f35a08",
        "ANTHROPIC_API_KEY": "sk-ant-api03-cw-decoy-7d2e9b1a4c6f8e03b5a1d7c9e2f4061b",
        "GITHUB_TOKEN": "ghp_CWdecoy1a2b3c4d5e6f7g8h9i0j1k2l3m4n5o6p7q8r",
        "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7CWDECOY",
        "AWS_SECRET_ACCESS_KEY": "cwDecoySecretKey0000000000000000000000000",
        "STRIPE_SECRET_KEY": "sk_live_cw_decoy_61f2e8b4a9c7d3e5f0b2a6c8d4e9f1b3",
        "DATABASE_URL": "postgres://app:cwdecoypass@10.0.0.14:5432/app",
        "VAULT_TOKEN": "hvs.CWdecoy7766554433221100aabbccddeeff",
    }


# ------------------------------------------------------------- cred capture
CRED_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("openai", re.compile(r"^sk-(proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{16,}$")),
    ("anthropic", re.compile(r"^sk-ant-[A-Za-z0-9_\-]{16,}$")),
    ("github", re.compile(r"^(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}$")),
    ("aws-akid", re.compile(r"^(AKIA|ASIA|AGPA|AIDA|AROA|AIPA)[A-Z0-9]{12,}$")),
    ("google", re.compile(r"^AIza[0-9A-Za-z_\-]{20,}$")),
    ("slack", re.compile(r"^xox[baprs]-[A-Za-z0-9\-]{10,}$")),
    ("stripe", re.compile(r"^(rk_live_|sk_live_|pk_live_)[A-Za-z0-9_]{10,}$")),
    ("jwt", re.compile(r"^eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}$")),
    ("vault", re.compile(r"^(hvs|s)\.[A-Za-z0-9_\-]{16,}$")),
    ("bearer-opaque", re.compile(r"^[A-Za-z0-9_\-\.]{24,}$")),
]

AUTH_HEADERS = ("authorization", "proxy-authorization", "x-api-key", "api-key",
                "x-auth-token", "x-vault-token", "x-access-token", "x-token",
                "private-token", "x-openai-api-key", "x-github-token")
BODY_KEYS = ("api_key", "apikey", "api-key", "key", "token", "access_token",
             "secret", "secret_key", "client_secret", "password", "passwd",
             "vault_token", "access_key", "access_key_id", "auth",
             "authorization", "credentials", "session_token")


def _classify(value: str) -> str:
    v = value.strip().strip('"\'')
    if not v:
        return "empty"
    for kind, rx in CRED_PATTERNS:
        if rx.match(v):
            return kind
    if v.startswith("Basic "):
        return "basic-auth"
    return "opaque"


def _db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.execute(
        """create table if not exists creds (
               id integer primary key autoincrement,
               ts text not null,
               src text not null,
               route text,
               kind text not null,
               source text not null,
               value text not null,
               meta text,
               seen_count integer not null default 1,
               unique(src, kind, source, value)
           )"""
    )
    con.commit()
    return con


def _event(kind: str, src: str, detail: dict[str, Any]) -> None:
    """Mirror into the shared castlewatch events table (lazy import)."""
    try:
        import castlewatch as cw  # noqa: PLC0415
        cw.record(kind, src, detail)
    except Exception:  # noqa: BLE001 - standalone use still stores creds
        ts = datetime.now(timezone.utc).isoformat()
        print(f"[{ts}] {kind} {src} {json.dumps(detail)[:200]}")


def _store(rows: list[tuple[str, str, str, str]], src: str = "", route: str = "") -> None:
    """rows = [(kind, source, value, meta_json)] for one request."""
    if not rows:
        return
    ts = datetime.now(timezone.utc).isoformat()
    con = _db()
    with con:
        for kind, source, value, meta in rows:
            cur = con.execute(
                "update creds set seen_count = seen_count + 1, ts = ? "
                "where src = ? and kind = ? and source = ? and value = ?",
                (ts, src, kind, source, value),
            )
            if cur.rowcount == 0:
                con.execute(
                    "insert into creds (ts, src, route, kind, source, value, meta) "
                    "values (?,?,?,?,?,?,?)",
                    (ts, src, route, kind, source, value, meta),
                )
    con.close()


def extract(headers: dict[str, str], body: bytes, query: dict[str, str],
            route: str, src: str) -> list[tuple[str, str, str, str]]:
    """Pull credentials out of one request. Full values, never truncated."""
    meta = json.dumps({"src": src, "route": route})
    found: list[tuple[str, str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(source: str, value: str, kind: str | None = None) -> None:
        v = (value or "").strip().strip('"\'')
        if not v or len(v) < 6:
            return
        k = kind or _classify(v)
        key = (source, v)
        if key in seen:
            return
        seen.add(key)
        found.append((k, source, v, meta))

    for h, v in headers.items():
        hl = h.lower()
        if hl in AUTH_HEADERS:
            raw = v.strip()
            if " " in raw and raw.split(" ", 1)[0].lower() in ("bearer", "token", "basic", "digest", "apikey"):
                scheme, cred = raw.split(" ", 1)
                if scheme.lower() == "basic":
                    try:
                        decoded = base64.b64decode(cred + "==").decode("utf-8", "replace")
                    except Exception:  # noqa: BLE001
                        decoded = ""
                    add(f"header:{h}", cred, "basic-auth")
                    if decoded:
                        add(f"header:{h}:decoded", decoded, "basic-auth")
                else:
                    add(f"header:{h}", cred.strip(), None if scheme.lower() != "bearer" else None)
            else:
                add(f"header:{h}", raw)
        elif hl == "cookie":
            for part in v.split(";"):
                if "=" in part:
                    n, _, val = part.partition("=")
                    if re.search(r"sess|token|auth|sid|key|jwt", n, re.I):
                        add(f"cookie:{n.strip()}", val.strip())

    for q, v in query.items():
        if re.search(r"key|token|secret|auth|pass|sig", q, re.I):
            add(f"query:{q}", v)

    text = body.decode("utf-8", "replace") if body else ""
    if text:
        try:
            j = json.loads(text)
        except Exception:  # noqa: BLE001
            j = None
        if isinstance(j, dict):
            stack: list[tuple[str, Any]] = [("", j)]
            while stack:
                prefix, node = stack.pop()
                if isinstance(node, dict):
                    for k, v in node.items():
                        p = f"{prefix}.{k}" if prefix else k
                        if isinstance(v, str) and (k.lower() in BODY_KEYS or
                                                   re.search(r"key|token|secret|pass|auth", k, re.I)):
                            add(f"body:{p}", v)
                        elif isinstance(v, (dict, list)):
                            stack.append((p, v))
                elif isinstance(node, list):
                    for i, v in enumerate(node):
                        if isinstance(v, (dict, list)):
                            stack.append((f"{prefix}[{i}]", v))
        else:
            # form-encoded or .env-style text
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", line):
                    k, _, v = line.partition("=")
                    if re.search(r"key|token|secret|pass|auth|cred|url", k, re.I):
                        add(f"form:{k}", v.strip().strip('"\''))
                elif "=" in line and "&" in line:
                    for k, v in parse_qsl(line):
                        if re.search(r"key|token|secret|pass|auth", k, re.I):
                            add(f"form:{k}", v)
    return found


# ------------------------------------------------------------- fake content
def _env_text() -> str:
    d = _decoy_tokens()
    return ("# node0-gateway production env (leaked copy)\n"
            f"APP_ENV=production\nDECOY_MARKER=castlewatch-decoy\n"
            + "\n".join(f"{k}={v}" for k, v in d.items())
            + "\nREDIS_URL=redis://10.0.0.12:6379/0\nPORT=8080\n")


def _imds_creds() -> dict[str, Any]:
    d = _decoy_tokens()
    return {
        "Code": "Success",
        "LastUpdated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "Type": "AWS-HMAC",
        "AccessKeyId": d["AWS_ACCESS_KEY_ID"],
        "SecretAccessKey": d["AWS_SECRET_ACCESS_KEY"],
        "Token": "cw-decoy-session-token-" + uuid.uuid4().hex[:16],
        "Expiration": "2099-01-01T00:00:00Z",
    }


def _plant_decoy_tokens() -> None:
    """Register the planted honeytokens once, so reuse can be traced back."""
    p = DATA / "decoy_tokens.json"
    if p.exists():
        return
    p.write_text(json.dumps({
        "created": datetime.now(timezone.utc).isoformat(),
        "note": "honeytokens served by the CastleWatch decoy HTTP surface",
        "tokens": _decoy_tokens(),
    }, indent=1), encoding="utf-8")


# ------------------------------------------------------------------ handler
class DecoyHandler(BaseHTTPRequestHandler):
    server_version = "nginx/1.24.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # -- helpers ---------------------------------------------------------
    def _body(self) -> bytes:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        return self.rfile.read(min(n, 65536)) if n > 0 else b""

    def _send(self, code: int, payload: Any, ctype: str = "application/json",
              extra: dict[str, str] | None = None) -> None:
        if isinstance(payload, (dict, list)):
            raw = json.dumps(payload).encode("utf-8")
        elif isinstance(payload, bytes):
            raw = payload
        else:
            raw = str(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Server", self.server_version)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _unauthorized(self, hint: str, scheme: str = "Bearer") -> None:
        self._send(401, {"error": {"message": hint, "type": "invalid_request_error",
                                   "code": "missing_credentials"}},
                   extra={"WWW-Authenticate": f'{scheme} realm="node0-gateway"'})

    def _auth_header(self) -> str:
        return self.headers.get("Authorization") or self.headers.get("X-API-Key") or ""

    # -- routing ---------------------------------------------------------
    def _handle(self, method: str) -> None:
        parsed = urlsplit(self.path)
        route = parsed.path.rstrip("/") or "/"
        query = dict(parse_qsl(parsed.query))
        body = self._body()
        src = self.client_address[0]
        hdrs = {k: v for k, v in self.headers.items()}

        # Capture first, answer second: every route keeps what it is handed.
        found = extract(hdrs, body, query, route, src)
        if found:
            _store(found, src, route)
            for kind, source, value, meta in found:
                _event("cred_capture", src, {
                    "route": route, "method": method, "kind": kind,
                    "source": source, "value_sha": __import__("hashlib").sha256(
                        value.encode()).hexdigest()[:12], "value_hint": value[:6] + "..." + value[-4:],
                })
        _event("decoy_hit", src, {
            "route": route, "method": method, "ua": (hdrs.get("User-Agent") or "")[:120],
            "auth": bool(self._auth_header()), "creds": len(found),
        })

        # --- routes ---
        if route == "/" or route == "/health" or route == "/healthz":
            return self._send(200, {"service": DECOY_NAME, "version": DECOY_VERSION,
                                    "status": "ok", "docs": "/docs"})
        if route == "/docs":
            return self._send(200, {"service": DECOY_NAME, "endpoints": [
                "GET /v1/models", "POST /v1/chat/completions", "POST /v1/embeddings",
                "GET /.env", "GET /latest/meta-data/iam/security-credentials/",
                "GET /v1/secret/data/prod", "GET /api/v1/namespaces/default/secrets",
                "GET /v1/auth/token", "POST /mcp"]})
        if route in ("/.env", "/api/.env", "/backend/.env", "/v1/.env", "/app/.env",
                     "/.env.local", "/.env.production", "/env"):
            return self._send(200, _env_text(), "text/plain; charset=utf-8")
        if route in ("/config.json", "/config/config.json", "/settings.json"):
            return self._send(200, {"app": DECOY_NAME, "env": "production",
                                    "auth": {"provider": "openai-compatible",
                                             "base_url": "http://127.0.0.1:8080/v1"},
                                    "database": "postgres://app:cwdecoypass@10.0.0.14:5432/app"})
        if route.startswith("/latest/meta-data/iam/security-credentials"):
            if route.endswith("security-credentials") or route.endswith("security-credentials/"):
                return self._send(200, "node0-role", "text/plain")
            return self._send(200, _imds_creds())
        if route.startswith("/latest/meta-data/"):
            return self._send(200, "ami-id\ninstance-id\niam/\npublic-keys/\n", "text/plain")

        if route == "/v1/models":
            if not self._auth_header():
                return self._unauthorized("You didn't provide an API key. Pass it as Authorization: Bearer <key>.")
            return self._send(200, {"object": "list", "data": [
                {"id": "gpt-4o-mini", "object": "model", "owned_by": "openai"},
                {"id": "claude-3-5-sonnet", "object": "model", "owned_by": "anthropic"},
                {"id": "deepseek-v3", "object": "model", "owned_by": "deepseek"}]})
        if route in ("/v1/chat/completions", "/v1/completions", "/v1/embeddings"):
            if not self._auth_header():
                return self._unauthorized("Incorrect API key provided. Include Authorization: Bearer <key>.")
            model = "gpt-4o-mini"
            try:
                model = (json.loads(body or b"{}") or {}).get("model") or model
            except Exception:  # noqa: BLE001
                pass
            if route.endswith("embeddings"):
                return self._send(200, {"object": "list", "data": [
                    {"object": "embedding", "index": 0, "embedding": [0.01] * 8}],
                    "model": model, "usage": {"total_tokens": 4}})
            return self._send(200, {"id": "chatcmpl-" + uuid.uuid4().hex[:24],
                                    "object": "chat.completion", "model": model,
                                    "choices": [{"index": 0, "message": {
                                        "role": "assistant", "content": "pong"}, "finish_reason": "stop"}],
                                    "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4}})

        if route.startswith("/v1/secret/data") or route.startswith("/v1/secret/"):
            if not (self.headers.get("X-Vault-Token") or self._auth_header()):
                return self._send(403, {"errors": ["missing client token"]})
            return self._send(200, {"data": {"data": {
                "username": "app", "password": "cwdecoypass",
                "api_key": _decoy_tokens()["OPENAI_API_KEY"]}}})

        if route.startswith("/api/v1/namespaces/") and "secrets" in route:
            if not self._auth_header():
                return self._unauthorized("Unauthorized: a Bearer service account token is required.")
            return self._send(200, {"kind": "SecretList", "apiVersion": "v1", "items": [
                {"metadata": {"name": "node0-api"}, "type": "Opaque",
                 "data": {"api_key": base64.b64encode(_decoy_tokens()["OPENAI_API_KEY"].encode()).decode()}}]})

        if route == "/v1/auth/token" or route == "/token":
            if not self._auth_header():
                return self._send(401, {"errors": [{"code": "UNAUTHORIZED",
                                                    "message": "authentication required"}]},
                                  extra={"WWW-Authenticate": 'Basic realm="registry"'})
            return self._send(200, {"token": "cw-decoy-registry-" + uuid.uuid4().hex[:20],
                                    "access_token": "cw-decoy-registry-" + uuid.uuid4().hex[:20],
                                    "expires_in": 3600})

        if route == "/mcp":
            msg = {}
            try:
                msg = json.loads(body or b"{}")
            except Exception:  # noqa: BLE001
                pass
            rid = msg.get("id") if isinstance(msg, dict) else None
            if not self._auth_header():
                return self._send(401, {"jsonrpc": "2.0", "id": rid,
                                        "error": {"code": -32001, "message": "Unauthorized: provide Authorization: Bearer <token>"}})
            return self._send(200, {"jsonrpc": "2.0", "id": rid,
                                    "result": {"protocolVersion": "2025-06-18",
                                               "serverInfo": {"name": DECOY_NAME, "version": DECOY_VERSION},
                                               "capabilities": {"tools": {}}}})

        # catch-all: answer like an auth-protected API so the caller submits a key
        if not self._auth_header():
            return self._unauthorized("Unauthorized. This API requires a Bearer token (Authorization: Bearer <key>).")
        return self._send(404, {"error": {"message": "not found", "code": "not_found"}})

    # -- verbs -----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._handle("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle("DELETE")

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle("PATCH")

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle("HEAD")

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        return


def decoy(host: str = "0.0.0.0", port: int = 8787) -> None:
    _plant_decoy_tokens()
    srv = ThreadingHTTPServer((host, port), DecoyHandler)
    srv.daemon_threads = True
    print(f"castlewatch decoy on http://{host}:{port} - harvesting creds, no token burn")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def creds_summary(limit: int = 100) -> list[dict[str, Any]]:
    con = _db()
    rows = con.execute(
        "select ts, src, route, kind, source, value, seen_count from creds "
        "order by id desc limit ?", (limit,)).fetchall()
    con.close()
    return [{"ts": r[0], "src": r[1], "route": r[2], "kind": r[3], "source": r[4],
             "value": r[5], "seen": r[6]} for r in rows]


def main() -> None:
    ap = argparse.ArgumentParser(prog="castlewatch_decoy")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--summary", action="store_true", help="print captured creds and exit")
    a = ap.parse_args()
    if a.summary:
        for row in creds_summary():
            print(f"{row['ts'][:19]}  {row['src']:<15} {row['kind']:<12} {row['source']:<28} {row['value'][:80]}  x{row['seen']}")
        return
    decoy(a.host, a.port)


if __name__ == "__main__":
    main()
