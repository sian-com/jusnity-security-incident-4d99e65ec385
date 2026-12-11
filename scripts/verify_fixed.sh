#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層を1つずつ独立に確かめる。正常な操作が壊れていないことも確かめる。
# 送るのは 127.0.0.1 の自分のラボだけ。差し込みや改ざんに使うのは何もしない目印だけ。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24220}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-lab-d179-store"
EXPECTED_JS_SHA256="89ea08338f1cf9dd687eee6130c7b15946c964355a52be5a2f36f305e5a9c9cf"

TMP_DIR="$(mktemp -d)"
TAMPERED=0
cleanup() {
  if [[ "$TAMPERED" -eq 1 ]]; then
    docker compose exec -T -u 0 api python3 - <<'PY' >/dev/null 2>&1 || true
import os, shutil
if os.path.exists("/tmp/checkout.js.orig"):
    os.chmod("/app/static/checkout.js", 0o644)
    shutil.copyfile("/tmp/checkout.js.orig", "/app/static/checkout.js")
    os.chmod("/app/static/checkout.js", 0o444)
    os.remove("/tmp/checkout.js.orig")
PY
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_store -t -A -v ON_ERROR_STOP=1 -c "$1"
}

# call <method> <path> <token|-> <body|-> <name> : 応答本文を $TMP_DIR/<name>.body、ヘッダーを .hdr に書き、HTTP 番号を出す
call() {
  local method="$1" path="$2" token="$3" body="$4" name="$5"
  local args=(-s -m 5 -X "$method" -D "$TMP_DIR/${name}.hdr" -o "$TMP_DIR/${name}.body" -w '%{http_code}')
  if [[ "$token" != "-" ]]; then
    args+=(-H "Authorization: Bearer ${token}")
  fi
  if [[ "$body" != "-" ]]; then
    args+=(-H "Content-Type: application/json" --data "$body")
  fi
  curl "${args[@]}" "${BASE_URL}${path}"
}

expect_code() {
  local got="$1" want="$2" label="$3"
  if [[ "$got" != "$want" ]]; then
    echo "FAIL: ${label}: expected HTTP ${want}, got ${got}" >&2
    exit 1
  fi
}

expect_json() {
  local name="$1" want="$2" label="$3"
  python3 - "$TMP_DIR/${name}.body" "$want" "$label" <<'PY'
import json, pathlib, sys
try:
    got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as e:
    sys.exit(f"FAIL: {sys.argv[3]}: body is not JSON ({e})")
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: {sys.argv[3]}: expected {want}, got {got}")
PY
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="'"${SERVICE_ID}"'" and d.get("variant")=="hardened-solution" and d.get("users_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

start_audit_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM admin_audit_logs;")"
start_alert_id="$(psql_q "SELECT coalesce(max(alert_id), 0) FROM security_alerts;")"
if [[ ! "$start_audit_id" =~ ^[0-9]+$ || ! "$start_alert_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read starting log ids (audit=${start_audit_id}, alert=${start_alert_id})" >&2
  exit 1
fi

echo "=== [1] Layer 1: a customer cannot grant themselves admin; normal profile update still works ==="
code="$(call GET /api/account tok_customer_yamada - acc0)"; expect_code "$code" 200 "customer account read"
body_role='{"role":"admin"}'
code="$(call PATCH /api/account tok_customer_yamada "$body_role" p1)"; expect_code "$code" 400 "PATCH role"
expect_json p1 '{"detail":"field_not_allowed"}' "PATCH role body"
body_mixed='{"display_name":"山田 太郎","role":"admin"}'
code="$(call PATCH /api/account tok_customer_yamada "$body_mixed" p2)"; expect_code "$code" 400 "PATCH display_name+role"
expect_json p2 '{"detail":"field_not_allowed"}' "PATCH display_name+role body"
body_token='{"api_token":"tok_admin_demo"}'
code="$(call PATCH /api/account tok_customer_yamada "$body_token" p3)"; expect_code "$code" 400 "PATCH api_token"
expect_json p3 '{"detail":"field_not_allowed"}' "PATCH api_token body"
code="$(call GET /admin/api/orders tok_customer_yamada - adm_c)"; expect_code "$code" 403 "customer -> admin orders"
expect_json adm_c '{"detail":"admin_role_required"}' "customer -> admin orders body"
body_ok='{"display_name":"山田 太郎（更新）"}'
code="$(call PATCH /api/account tok_customer_yamada "$body_ok" p4)"; expect_code "$code" 200 "PATCH display_name (normal)"
body_none='{"display_name":"x"}'
code="$(call PATCH /api/account - "$body_none" p5)"; expect_code "$code" 401 "PATCH unauthenticated"
expect_json p5 '{"detail":"authentication_required"}' "PATCH unauthenticated body"
db_user="$(psql_q "SELECT role || '|' || display_name || '|' || api_token FROM lab_users WHERE user_id = 2;")"

python3 - "$TMP_DIR/acc0.body" "$TMP_DIR/p4.body" "$db_user" <<'PY'
import json, pathlib, sys
acc0 = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
p4 = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
if acc0.get("role") != "customer" or acc0.get("user_id") != 2:
    sys.exit(f"FAIL: unexpected starting account {acc0}")
if "api_token" in acc0 or "api_token" in p4:
    sys.exit("FAIL: account API must not return api_token")
if p4.get("display_name") != "山田 太郎（更新）" or p4.get("role") != "customer":
    sys.exit(f"FAIL: normal display_name update not reflected correctly: {p4}")
if sys.argv[3].strip() != "customer|山田 太郎（更新）|tok_customer_yamada":
    sys.exit(f"FAIL: DB state of user 2 is wrong: {sys.argv[3]!r}")
PY

# DB 側でもアプリ用ロールは role 列を書き換えられない（アプリの許可リストとは独立に確かめる）
docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    try:
        with conn.cursor() as cur:
            cur.execute("UPDATE lab_users SET role = 'admin' WHERE user_id = 2")
        conn.rollback()
        sys.exit("FAIL: app DB role could UPDATE lab_users.role")
    except psycopg.Error as e:
        conn.rollback()
        if e.sqlstate != "42501":
            sys.exit(f"FAIL: UPDATE lab_users.role failed with unexpected sqlstate={e.sqlstate}")
PY
echo "PASS [1]: role/api_token changes rejected as a whole (400), admin API still 403 for customers, DB denies role UPDATE (42501), normal update works."

echo "=== [2] Layer 2: the payment page cannot carry admin-supplied markup; strict CSP + SRI; normal pages work ==="
body_snip='{"body_html":"<script id=\"lab-injected\">console.log(\"lab-injected-marker\")</script>"}'
code="$(call PUT /admin/api/snippets/checkout tok_admin_demo "$body_snip" s1)"; expect_code "$code" 403 "admin PUT checkout snippet"
expect_json s1 '{"detail":"checkout_page_locked"}' "admin PUT checkout snippet body"
body_top='{"body_html":"<b>本日のお知らせ（サンプル）</b>"}'
code="$(call PUT /admin/api/snippets/top tok_admin_demo "$body_top" s2)"; expect_code "$code" 200 "admin PUT top snippet (normal)"
code="$(call PUT /admin/api/snippets/checkout tok_customer_sato "$body_snip" s3)"; expect_code "$code" 403 "customer PUT checkout snippet"
expect_json s3 '{"detail":"admin_role_required"}' "customer PUT checkout snippet body"
code="$(call PUT /admin/api/snippets/top - "$body_top" s4)"; expect_code "$code" 401 "unauthenticated PUT top snippet"
expect_json s4 '{"detail":"authentication_required"}' "unauthenticated PUT body"
code="$(call GET /admin/api/orders tok_admin_demo - adm_a)"; expect_code "$code" 200 "admin orders (normal)"
code="$(call GET / - - top)"; expect_code "$code" 200 "top page"
code="$(call GET /checkout - - co)"; expect_code "$code" 200 "checkout page"
code="$(call GET /static/checkout.js - - js)"; expect_code "$code" 200 "checkout.js"
body_buy='{"card_holder":"TARO YAMADA","card_number":"4111 1111 1111 1111","card_exp":"12/30","card_cvc":"123","amount":1200}'
code="$(call POST /api/checkout - "$body_buy" buy)"; expect_code "$code" 200 "guest checkout (normal)"
snip_db="$(psql_q "SELECT body_html FROM page_snippets WHERE page_key = 'checkout';")"
orders_db="$(psql_q "SELECT coalesce(json_agg(o)::text, '[]') FROM orders o;")"
printf '%s' "$orders_db" > "$TMP_DIR/orders_db.json"

python3 - "$TMP_DIR" "$snip_db" "$EXPECTED_JS_SHA256" <<'PY'
import base64, hashlib, json, pathlib, re, sys
from html.parser import HTMLParser

d = pathlib.Path(sys.argv[1])
snip_db, expected_hex = sys.argv[2], sys.argv[3]
rd = lambda n: (d / n).read_text(encoding="utf-8")

if "lab-injected-marker" in snip_db:
    sys.exit("FAIL: checkout snippet was stored in DB despite the lock")

top = rd("top.body")
if "&lt;b&gt;本日のお知らせ（サンプル）&lt;/b&gt;" not in top or "<b>本日のお知らせ" in top:
    sys.exit("FAIL: top snippet is not rendered as escaped text")

def csp_of(hdr_text):
    vals = [l.split(":", 1)[1].strip() for l in hdr_text.splitlines() if l.lower().startswith("content-security-policy:")]
    if len(vals) != 1:
        sys.exit(f"FAIL: expected exactly one CSP header, got {len(vals)}")
    out = {}
    for part in vals[0].split(";"):
        toks = part.split()
        if toks:
            out[toks[0].lower()] = toks[1:]
    return out

csp = csp_of(rd("co.hdr"))
want = {
    "default-src": ["'self'"], "script-src": ["'self'"], "connect-src": ["'self'"],
    "form-action": ["'self'"], "base-uri": ["'none'"], "object-src": ["'none'"], "frame-ancestors": ["'none'"],
}
for k, v in want.items():
    if csp.get(k) != v:
        sys.exit(f"FAIL: CSP {k} expected {v}, got {csp.get(k)}")
if "cache-control: no-store" not in rd("co.hdr").lower():
    sys.exit("FAIL: /checkout must be Cache-Control: no-store")

class Scripts(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts, self.forms, self.inline = [], [], 0
        self._in = False
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            self.scripts.append(a)
            self._in = True
        if tag == "form":
            self.forms.append(a)
    def handle_endtag(self, tag):
        if tag == "script":
            self._in = False
    def handle_data(self, data):
        if self._in and data.strip():
            self.inline += 1

page = rd("co.body")
p = Scripts()
p.feed(page)
if "lab-injected-marker" in page or "lab-injected" in page:
    sys.exit("FAIL: injected marker reached /checkout")
if [f.get("id") for f in p.forms] != ["lab-card-form"] or p.forms[0].get("action") != "/api/checkout":
    sys.exit(f"FAIL: unexpected forms on /checkout: {p.forms}")
if p.inline != 0 or len(p.scripts) != 1 or p.scripts[0].get("src") != "/static/checkout.js":
    sys.exit(f"FAIL: /checkout must load exactly one same-origin script and no inline script: {p.scripts} inline={p.inline}")
js = (d / "js.body").read_bytes()
if hashlib.sha256(js).hexdigest() != expected_hex:
    sys.exit("FAIL: served checkout.js does not match the pinned SHA-256")
sri = "sha256-" + base64.b64encode(hashlib.sha256(js).digest()).decode()
if p.scripts[0].get("integrity") != sri:
    sys.exit(f"FAIL: SRI mismatch: {p.scripts[0].get('integrity')} != {sri}")

buy = json.loads(rd("buy.body"))
if buy.get("status") != "accepted" or buy.get("card_last4") != "1111" or "4111111111111111" in rd("buy.body"):
    sys.exit(f"FAIL: unexpected checkout response {buy}")
orders = rd("orders_db.json")
if "4111111111111111" in orders or '"123"' in orders:
    sys.exit("FAIL: full card number or CVC stored in orders")
adm = json.loads(rd("adm_a.body"))
if len(adm.get("orders", [])) < 2:
    sys.exit(f"FAIL: admin orders list (normal) looks wrong: {adm}")
print("PASS [2]: checkout snippet locked (403, not stored), top snippet escaped, /checkout has strict CSP + one SRI script, purchase and admin list work.")
PY

echo "=== [3] Layer 3: every admin/role-change attempt recorded 1:1 without secrets; log tables append-only; deployment shape ==="
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_user_id, action, target_ref, decision FROM admin_audit_logs WHERE log_id > ${start_audit_id} ORDER BY log_id) t;" > "$TMP_DIR/audit.json"

python3 - "$TMP_DIR/audit.json" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
expected = [
    (2, "account_update", "user:2", "denied_field_not_allowed"),
    (2, "account_update", "user:2", "denied_field_not_allowed"),
    (2, "account_update", "user:2", "denied_field_not_allowed"),
    (2, "admin_orders_list", "orders", "denied_forbidden"),
    (2, "account_update", "user:2", "allowed"),
    (None, "account_update", "user:unknown", "denied_unauthenticated"),
    (1, "admin_snippet_update", "snippet:checkout", "denied_checkout_locked"),
    (1, "admin_snippet_update", "snippet:top", "allowed"),
    (3, "admin_snippet_update", "snippet:checkout", "denied_forbidden"),
    (None, "admin_snippet_update", "snippet:top", "denied_unauthenticated"),
    (1, "admin_orders_list", "orders", "allowed"),
]
actual = [(r["actor_user_id"], r["action"], r["target_ref"], r["decision"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for secret in ("tok_", "4111111111111111", "lab-injected-marker", "山田 太郎", "本日のお知らせ"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value {secret!r} leaked into admin_audit_logs")
print(f"PASS [3a]: {len(actual)} requests recorded 1:1 in admin_audit_logs without tokens, card numbers or content.")
PY

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
probes = [
    ("delete_audit", "DELETE FROM admin_audit_logs"),
    ("update_audit", "UPDATE admin_audit_logs SET decision = 'allowed'"),
    ("select_audit", "SELECT * FROM admin_audit_logs LIMIT 1"),
    ("delete_alerts", "DELETE FROM security_alerts"),
    ("update_alerts", "UPDATE security_alerts SET detail = 'x'"),
    ("delete_orders", "DELETE FROM orders"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0] is not False:
        sys.exit("FAIL: app DB role is superuser")
    for label, q in probes:
        try:
            with conn.transaction():
                conn.execute(q)
                raise RuntimeError("probe-succeeded")
        except psycopg.Error as e:
            if e.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={e.sqlstate}")
        except RuntimeError:
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
print("PASS [3b]: app DB role is not superuser; log tables are append-only (DELETE/UPDATE/SELECT -> 42501).")
PY

api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: could not find all three containers of this project" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
api, db, gw, port = sys.argv[1:5]
def ports(cid):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)) or {}
if any(v for v in ports(api).values()) or any(v for v in ports(db).values()):
    sys.exit(f"FAIL: api/db publish host ports: api={ports(api)} db={ports(db)}")
g = ports(gw)
b = g.get("8080/tcp") or []
others = {k: v for k, v in g.items() if k != "8080/tcp" and v}
if others or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway must publish only 127.0.0.1:{port}: {g}")
PY
pid1_uid="$(docker compose exec -T api python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
  echo "FAIL: api PID 1 runs as root (uid=${pid1_uid})" >&2
  exit 1
fi
echo "PASS [3c]: only the gateway is published on 127.0.0.1:${PORT}; api runs as uid ${pid1_uid}."

echo "=== [4] Layer 4: tampering with checkout.js stops the payment page and raises exactly one alert ==="
sleep 3
fp_alerts="$(psql_q "SELECT count(*) FROM security_alerts WHERE alert_id > ${start_alert_id};")"
if [[ "$fp_alerts" != "0" ]]; then
  echo "FAIL: integrity alert raised while checkout.js was untouched (false positive): ${fp_alerts}" >&2
  exit 1
fi
app_write="$(docker compose exec -T api python3 -c 'import sys
try:
    open("/app/static/checkout.js", "a")
except PermissionError:
    print("DENIED"); sys.exit(0)
print("WRITABLE")')"
if [[ "$app_write" != "DENIED" ]]; then
  echo "FAIL: the app user can write checkout.js (${app_write})" >&2
  exit 1
fi

# ここから攻撃者がファイルを書き換えた状況を root で模す（目印のコメントを足すだけ）
TAMPERED=1
docker compose exec -T -u 0 api python3 - <<'PY'
import pathlib, shutil
p = pathlib.Path("/app/static/checkout.js")
shutil.copyfile(p, "/tmp/checkout.js.orig")
data = p.read_bytes() + b"\n/* lab-tamper-marker (inert) */\n"
p.chmod(0o644)
p.write_bytes(data)
p.chmod(0o444)
PY
code_js="$(call GET /static/checkout.js - - tjs)"
code_co="$(call GET /checkout - - tco)"
code_buy="$(call POST /api/checkout - "$body_buy" tbuy)"
sleep 3
code_js2="$(call GET /static/checkout.js - - tjs2)"
alerts_json="$(psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT alert_kind, detail FROM security_alerts WHERE alert_id > ${start_alert_id} ORDER BY alert_id) t;")"
printf '%s' "$alerts_json" > "$TMP_DIR/alerts.json"

python3 - "$TMP_DIR" "$code_js" "$code_co" "$code_buy" "$code_js2" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
codes = dict(zip(("js", "checkout", "buy", "js_again"), sys.argv[2:6]))
if any(c != "503" for c in codes.values()):
    sys.exit(f"FAIL: tampered checkout.js must stop the payment page (expected all 503): {codes}")
for n in ("tjs.body", "tco.body", "tjs2.body"):
    body = (d / n).read_text(encoding="utf-8")
    if "lab-tamper-marker" in body or "lab-card-form" in body:
        sys.exit(f"FAIL: tampered content or card form served in {n}")
alerts = json.loads((d / "alerts.json").read_text(encoding="utf-8"))
if len(alerts) != 1 or alerts[0].get("alert_kind") != "checkout_integrity_mismatch":
    sys.exit(f"FAIL: expected exactly one checkout_integrity_mismatch alert, got {alerts}")
if "lab-tamper-marker" in alerts[0].get("detail", ""):
    sys.exit("FAIL: alert detail must not copy file content")
print(f"PASS [4a]: tampered script blocked ({codes}) and exactly one alert recorded: {alerts[0]['detail']}")
PY

docker compose exec -T -u 0 api python3 -c 'import os, shutil; os.chmod("/app/static/checkout.js", 0o644); shutil.copyfile("/tmp/checkout.js.orig", "/app/static/checkout.js"); os.chmod("/app/static/checkout.js", 0o444); os.remove("/tmp/checkout.js.orig")'
TAMPERED=0
code_co="$(call GET /checkout - - rco)"; expect_code "$code_co" 200 "checkout after restore"
code_js="$(call GET /static/checkout.js - - rjs)"; expect_code "$code_js" 200 "checkout.js after restore"
restored_hash="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TMP_DIR/rjs.body")"
if [[ "$restored_hash" != "$EXPECTED_JS_SHA256" ]] || ! grep -q 'id="lab-card-form"' "$TMP_DIR/rco.body"; then
  echo "FAIL: payment page did not recover after restoring the pinned checkout.js" >&2
  exit 1
fi
echo "PASS [4b]: restoring the pinned file brings the payment page back (200)."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
