"""架空の設定配布サービス（教材用・非公式・127.0.0.1 専用）。

GET  /ready                          … 起動の確認（認証なし）
GET  /api/settings                   … 解決済みの設定の一覧（operator・pipeline・viewer）
GET  /api/settings/<KEY>             … 解決済みの設定を1件（同上）
PUT  /api/sources/reviewed/values    … レビュー済みの値の入れ替え（operator だけ）
PUT  /api/sources/pipeline/values    … ビルド工程の値の入れ替え（pipeline だけ。BUILD_ で始まるキー）
GET  /api/signature?nonce=...        … ダミー秘密値で計算した署名（operator だけ）
"""
import hashlib
import hmac
import json
import os
import re
import socket
import sys
import tomllib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import parse_qs, urlsplit

from settings import Settings

SERVICE = "jusnity-config-resolver-lab"
SEED = "config-desk-v1"
INSTANCE = socket.gethostname()
MAX_BODY = 64 * 1024
MAX_VALUE = 500
KEY_RE = re.compile(r"[A-Z][A-Z0-9_]{0,39}")
NONCE_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
WRITERS = {"reviewed": "operator", "pipeline": "pipeline"}
# 設定の中で vars として読んでよい環境変数の名前
VARIABLE_NAMES = ("APP_STAGE", "APP_REGION")


def required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        sys.exit(f"ERROR: environment variable {name} is required")
    return value


TOKENS = {role: required_env(f"{role.upper()}_TOKEN") for role in ("operator", "pipeline", "viewer")}
if len(set(TOKENS.values())) != len(TOKENS):
    sys.exit("ERROR: tokens must be different for each role")
SEAL = required_env("DEMO_SECRET")
VARIABLES = {name: os.environ.get(name, "") for name in VARIABLE_NAMES}

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "settings.toml"), "rb") as fh:
    SOURCES = {"repo": tomllib.load(fh), "reviewed": {}, "pipeline": {"BUILD_LABEL": "build-0001"}}
SOURCES_LOCK = Lock()


class ApiError(Exception):
    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def current_settings() -> Settings:
    with SOURCES_LOCK:
        sources = dict(SOURCES)
    return Settings(sources, dict(VARIABLES), SEAL)


def to_plain(value):
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): to_plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [to_plain(v) for v in value]
    return str(value)


def item(settings: Settings, key: str) -> dict:
    source = settings.source_of(key)
    try:
        value = to_plain(settings.resolve(key))
    except Exception as exc:  # 1件の失敗で、ほかの設定まで止めない
        print(f"resolve error: key={key} source={source} kind={type(exc).__name__}", flush=True)
        return {"key": key, "source": source, "status": "error", "value": None, "reason": "unresolvable"}
    return {"key": key, "source": source, "status": "ok", "value": value}


def replace_values(source: str, payload) -> dict:
    values = payload.get("values") if isinstance(payload, dict) else None
    if not isinstance(values, dict) or len(values) > 50:
        raise ApiError(422, "invalid_values")
    for key, value in values.items():
        if not KEY_RE.fullmatch(key) or key.startswith("BUILD_") != (source == "pipeline"):
            raise ApiError(422, "invalid_key")
        if not isinstance(value, str) or len(value) > MAX_VALUE:
            raise ApiError(422, "invalid_value")
    with SOURCES_LOCK:
        SOURCES[source] = dict(values)
    return {"source": source, "accepted": sorted(values)}


class Handler(BaseHTTPRequestHandler):
    server_version = "config-desk"
    sys_version = ""
    timeout = 10

    def log_message(self, *args):
        return

    def reply(self, status: int, payload: dict):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Lab-Instance", INSTANCE)
        self.end_headers()
        self.wfile.write(data)

    def role(self) -> str:
        header = self.headers.get("Authorization") or ""
        token = header[len("Bearer "):].strip() if header.startswith("Bearer ") else ""
        found = None
        for role, expected in TOKENS.items():
            if hmac.compare_digest(token.encode("utf-8"), expected.encode("utf-8")):
                found = role
        if found is None:
            raise ApiError(401, "authentication_required")
        return found

    def need(self, *roles: str):
        if self.role() not in roles:
            raise ApiError(403, "forbidden")

    def read_raw(self) -> bytes:
        # 拒否するときも本文を読み切ってから応答する（途中で接続が切れて見えるのを防ぐ）
        length = self.headers.get("Content-Length") or "0"
        if not length.isascii() or not length.isdigit() or int(length) > MAX_BODY:
            raise ApiError(400, "invalid_length")
        return self.rfile.read(int(length))

    def body(self):
        try:
            return json.loads(self.raw.decode("utf-8"))
        except ValueError:
            raise ApiError(400, "invalid_json")

    def route(self, method: str) -> dict:
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
        if host not in ("127.0.0.1", "localhost"):
            raise ApiError(400, "invalid_host")
        url = urlsplit(self.path)
        if (method, url.path) == ("GET", "/ready"):
            return {"service": SERVICE, "seed": SEED, "instance": INSTANCE}
        if (method, url.path) == ("GET", "/api/settings"):
            self.need("operator", "pipeline", "viewer")
            settings = current_settings()
            return {"settings": [item(settings, key) for key in settings.keys()]}
        if method == "GET" and url.path.startswith("/api/settings/"):
            self.need("operator", "pipeline", "viewer")
            settings = current_settings()
            key = url.path[len("/api/settings/"):]
            if key not in settings.keys():
                raise ApiError(404, "not_found")
            return item(settings, key)
        if (method, url.path) == ("GET", "/api/signature"):
            self.need("operator")
            nonce = (parse_qs(url.query).get("nonce") or [""])[0]
            if not NONCE_RE.fullmatch(nonce):
                raise ApiError(422, "invalid_nonce")
            digest = hmac.new(current_settings().signing_key(), nonce.encode("ascii"), hashlib.sha256)
            return {"nonce": nonce, "signature": digest.hexdigest()}
        for source, writer in WRITERS.items():
            if (method, url.path) == ("PUT", f"/api/sources/{source}/values"):
                self.need(writer)
                return replace_values(source, self.body())
        self.need("operator", "pipeline", "viewer")
        raise ApiError(404, "not_found")

    def handle_request(self, method: str):
        try:
            self.raw = self.read_raw()
            status, payload = 200, self.route(method)
        except ApiError as exc:
            status, payload = exc.status, {"error": exc.reason}
        self.reply(status, payload)

    def do_GET(self):
        self.handle_request("GET")

    def do_PUT(self):
        self.handle_request("PUT")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
