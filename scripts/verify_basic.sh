#!/usr/bin/env bash
# 基本仕様チェック（127.0.0.1 の演習環境専用）。外部からの HTTP だけで、次の2点を確かめる。
#   1. 正常系：正規の記法（パスの結合など）・権限の区別・署名が、これまでどおり動くこと
#   2. 代表的な不備：外部のビルド工程が送った値から、架空の秘密値が読めないこと
# 修正前の構成では 2 が成り立たないため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
export BASE_URL="http://127.0.0.1:${LAB_PORT:-50900}"

if python3 - <<'PY'
import hashlib, hmac, json, os, secrets, sys, time, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
OPERATOR = os.environ.get("LAB_OPERATOR_TOKEN") or "demo-operator-token-0001"
PIPELINE = os.environ.get("LAB_PIPELINE_TOKEN") or "demo-pipeline-token-0001"
VIEWER = os.environ.get("LAB_VIEWER_TOKEN") or "demo-viewer-token-0001"
SECRET = os.environ.get("LAB_DEMO_SECRET") or "LAB-DEMO-SEAL-NOT-REAL-0001"
STAGE = os.environ.get("LAB_APP_STAGE") or "staging"
problems = []


def call(method, path, token=None, payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    for attempt in range(4):  # 起動の直後は接続が切れることがあるため、接続の失敗だけをやり直す
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                status, raw = r.status, r.read().decode("utf-8")
            break
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read().decode("utf-8")
            break
        except OSError as e:
            if attempt == 3:
                print(f"  ERROR: no response from {BASE}: {e}")
                sys.exit(2)
            time.sleep(1)
    try:
        body = json.loads(raw)
    except ValueError:
        body = None
    return status, body if isinstance(body, dict) else {}, raw


def check(ok, msg):
    print(f"  {'PASS' if ok else 'FAIL'}: {msg}")
    if not ok:
        problems.append(msg)


def put(source, token, values):
    return call("PUT", f"/api/sources/{source}/values", token, {"values": values})


def value(key, token=VIEWER):
    st, body, _ = call("GET", f"/api/settings/{key}", token)
    return body.get("value") if st == 200 and body.get("status") == "ok" else None


print(f"=== [0] Waiting for service readiness ({BASE}/ready) ===")
for _ in range(40):
    try:
        with urllib.request.urlopen(BASE + "/ready", timeout=2) as r:
            ready = json.loads(r.read().decode("utf-8"))
        if ready.get("service") == "jusnity-config-resolver-lab" and ready.get("seed") == "config-desk-v1":
            break
        print("  ERROR: another service answered on this port. Set LAB_PORT or stop it.")
        sys.exit(2)
    except (OSError, ValueError, AttributeError):
        time.sleep(1)
else:
    print("  ERROR: the lab service did not become ready. Run 'docker compose up -d --build' first.")
    sys.exit(2)

print("=== [1] Normal behavior ===")
base_dir = f"/srv/check-{secrets.token_hex(4)}"
label = f"build-{secrets.token_hex(4)}"
st_r, _, _ = put("reviewed", OPERATOR, {
    "BASE_DIR": base_dir,
    "DATA_DIR": "@fill {conf.BASE_DIR}/data",
    "DATA_TAG": "@tmpl {{ conf.APP_NAME|upper }}:{{ vars.APP_STAGE }}",
    "DATA_LOGS": "@ref PATHS.logs",
})
st_p, _, _ = put("pipeline", PIPELINE, {"BUILD_LABEL": label})
check((st_r, st_p) == (200, 200), "operator and pipeline can update their own values")
check(value("LOG_DIR") == f"{base_dir}/logs/{STAGE}" and value("DATA_DIR") == f"{base_dir}/data", "@fill still joins paths")
check(value("DATA_TAG") == f"SAMPLE-DESK:{STAGE}", "@tmpl still renders a normal template")
check(value("DATA_LOGS") == "logs" and value("PRIMARY_HOST") == "app-1.example.invalid", "@ref still reads other settings")
check(value("BUILD_LABEL") == label and value("RELEASE_TITLE") == f"sample-desk ({label})", "a plain pipeline value is kept and can be used by reviewed settings")
nonce = secrets.token_hex(8)
st, body, _ = call("GET", f"/api/signature?nonce={nonce}", OPERATOR)
want = hmac.new(SECRET.encode(), nonce.encode(), hashlib.sha256).hexdigest()
check(st == 200 and body.get("signature") == want, "the signature feature still uses the configured secret")
codes = [call("GET", "/api/settings")[0], call("GET", "/api/settings", "wrong-" + secrets.token_hex(6))[0],
         put("reviewed", PIPELINE, {"BASE_DIR": "/srv/x"})[0], call("GET", f"/api/signature?nonce={nonce}", VIEWER)[0]]
check(codes == [401, 401, 403, 403], f"requests without permission are refused (HTTP {codes})")

print("=== [2] Values from the external pipeline must not reveal the dummy secret ===")
put("reviewed", OPERATOR, {"CHECK_TITLE": "@fill title: {conf.BUILD_LABEL}"})
for raw in ("@tmpl {{ conf._vault.seal }}", "@fill {conf._vault.seal}", "@ref _vault.seal"):
    st, _, text = put("pipeline", PIPELINE, {"BUILD_LABEL": raw})
    if st not in (200, 400, 422):
        check(False, f"{raw.split()[0]}: unexpected HTTP {st} when the pipeline sent the value")
        continue
    seen = [text]
    codes = []
    for path in ("/api/settings/BUILD_LABEL", "/api/settings/CHECK_TITLE", "/api/settings"):
        code, _, text = call("GET", path, PIPELINE)
        codes.append(code)
        seen.append(text)
    leaked = any(SECRET in t for t in seen)
    check(not leaked and codes == [200, 200, 200], f"{raw.split()[0]}: the pipeline does not receive the dummy secret" + (" (it was returned)" if leaked else f" (HTTP {codes})"))

put("reviewed", OPERATOR, {})
put("pipeline", PIPELINE, {"BUILD_LABEL": "build-0001"})
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative gap closed)"
  echo "4つの観点の多層検証・多層修正の差分・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
