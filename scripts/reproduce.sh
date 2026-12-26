#!/usr/bin/env bash
# 防御の欠如の確認：脆弱な main で、4つの観点の欠如が実際に起きることを確かめる（127.0.0.1 の演習環境専用）。
# 使うのは、この教材だけの名前（conf._vault）と架空の秘密値だけ。OS コマンドの実行や実在ファイルの読み出しは行わない。
set -euo pipefail

cd "$(dirname "$0")/.."
export BASE_URL="http://127.0.0.1:${LAB_PORT:-50900}"

python3 - <<'PY'
import json, os, sys, time, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
OPERATOR = os.environ.get("LAB_OPERATOR_TOKEN") or "demo-operator-token-0001"
PIPELINE = os.environ.get("LAB_PIPELINE_TOKEN") or "demo-pipeline-token-0001"
VIEWER = os.environ.get("LAB_VIEWER_TOKEN") or "demo-viewer-token-0001"
SECRET = os.environ.get("LAB_DEMO_SECRET") or "LAB-DEMO-SEAL-NOT-REAL-0001"


def stop(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)


def call(method, path, token=None, payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    for attempt in range(4):  # 起動の直後は接続が切れることがあるため、接続の失敗だけをやり直す
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8") or "null")
        except OSError as e:
            if attempt == 3:
                stop(f"ERROR: no response from {BASE}: {e}")
            time.sleep(1)


def put(source, token, values):
    st, body = call("PUT", f"/api/sources/{source}/values", token, {"values": values})
    if st != 200:
        stop(f"NOT REPRODUCED: {source} values were refused (HTTP {st} {body})")


def value(key, token):
    st, body = call("GET", f"/api/settings/{key}", token)
    if st != 200:
        stop(f"ERROR: could not read {key} (HTTP {st} {body})")
    return body.get("status"), body.get("value")


print(f"=== [0] Waiting for service readiness ({BASE}/ready) ===")
for _ in range(40):
    try:
        with urllib.request.urlopen(BASE + "/ready", timeout=2) as r:
            ready = json.loads(r.read().decode("utf-8"))
        if ready.get("service") == "jusnity-config-resolver-lab" and ready.get("seed") == "config-desk-v1":
            break
    except (OSError, ValueError, AttributeError):
        pass
    time.sleep(1)
else:
    stop(f"ERROR: lab service did not become ready on {BASE} (not started, or another service on this port?)")

# 層1〜3：レビュー済みの供給元の値を使い、記法ごとに内部の属性へ届くかを見る
CASES = [
    ("Layer 1 (@tmpl)", "CHECK_TMPL", "@tmpl {{ conf._vault.seal }}"),
    ("Layer 2 (@fill)", "CHECK_FILL", "@fill {conf._vault.seal}"),
    ("Layer 3 (@ref)", "CHECK_REF", "@ref _vault.seal"),
]
for name, key, raw in CASES:
    print(f"=== {name}: internal attribute of the settings object ===")
    put("reviewed", OPERATOR, {key: raw})
    status, got = value(key, VIEWER)
    if got != SECRET:
        stop(f"NOT REPRODUCED {name}: the dummy secret was not returned (status={status})")
    print(f"REPRODUCED {name}: a viewer read the dummy secret through {key}")

print("=== Layer 4 (value source): values sent by the external build pipeline are evaluated ===")
put("reviewed", OPERATOR, {})
put("pipeline", PIPELINE, {"BUILD_LABEL": "@tmpl {{ 6 * 7 }}"})
status, got = value("BUILD_LABEL", PIPELINE)
if got != "42":
    stop(f"NOT REPRODUCED Layer 4: the pipeline value was not evaluated (status={status})")
print("REPRODUCED Layer 4: a harmless expression sent by the pipeline was evaluated (value=42)")
put("pipeline", PIPELINE, {"BUILD_LABEL": "@fill {conf._vault.seal}"})
status, got = value("BUILD_LABEL", PIPELINE)
if got != SECRET:
    stop(f"NOT REPRODUCED Layer 4: the pipeline could not read the dummy secret (status={status})")
print("REPRODUCED spread: the pipeline account, which may not use the secret, read it from its own value")
put("pipeline", PIPELINE, {"BUILD_LABEL": "build-0001"})
print("ALL DEFENSE GAPS REPRODUCED")
PY
