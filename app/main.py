"""学習用デモストア（架空データのみ）。solution ブランチ＝多層修正済みの構成。

  層1 権限昇格：会員が変えてよい列を許可リストに限り、それ以外を含む要求は全体を拒否する
  層2 決済ページ：管理者でも決済ページに任意の HTML を出せない。CSP で外部・インラインを止める
  層3 記録：権限変更の試みと管理 API の利用を、許可・拒否とも admin_audit_logs に残す
  層4 改ざん検知：checkout.js を固定したハッシュと照合し、不一致なら配信を止めて通知する
"""
import base64
import hashlib
import hmac
import html
import os
import pathlib
import re
import threading
import time

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from psycopg import sql
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-lab-d179-store"
VARIANT = "hardened-solution"
STATIC_DIR = pathlib.Path(__file__).resolve().parent / "static"
CHECKOUT_JS = STATIC_DIR / "checkout.js"

# 層4：決済ページのスクリプトの正しいハッシュは、デプロイ時に環境変数で固定する（実行中のファイルからは作らない）
EXPECTED_JS_SHA256 = os.environ.get("CHECKOUT_JS_SHA256", "").strip().lower()
MONITOR_INTERVAL_S = 2.0

# 層1：会員が自分で変えてよい列だけ（role・api_token・user_id などは含めない）
SELF_UPDATABLE = ("display_name", "phone")
MAX_FIELD_LEN = 64

# 層2：外部スクリプト・インラインスクリプト・外部への送信を止める
CSP = (
    "default-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; "
    "img-src 'self'; style-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'"
)
KNOWN_PAGES = ("top", "checkout")
LOCKED_PAGES = ("checkout",)

app = FastAPI(title="demo store lab (hardened)", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Content-Security-Policy"] = CSP
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    path = request.url.path
    if path == "/checkout" or path.startswith("/api/") or path.startswith("/admin/") or path.startswith("/static/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True, row_factory=dict_row)


def bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def current_user(conn, authorization: str | None):
    token = bearer_token(authorization)
    if token is None:
        return None
    return conn.execute(
        "SELECT user_id, email, display_name, phone, role FROM lab_users WHERE api_token = %s",
        (token,),
    ).fetchone()


# ---- 層3：記録（トークン・カード番号・入力値そのものは書かない） ----
def audit(conn, actor_user_id, action: str, target_ref: str, decision: str) -> None:
    conn.execute(
        "INSERT INTO admin_audit_logs (actor_user_id, action, target_ref, decision) VALUES (%s, %s, %s, %s)",
        (actor_user_id, action, target_ref, decision),
    )


def require_admin(conn, authorization: str | None, action: str, target_ref: str):
    user = current_user(conn, authorization)
    if user is None:
        audit(conn, None, action, target_ref, "denied_unauthenticated")
        return None, JSONResponse(status_code=401, content={"detail": "authentication_required"})
    if user["role"] != "admin":
        audit(conn, user["user_id"], action, target_ref, "denied_forbidden")
        return user, JSONResponse(status_code=403, content={"detail": "admin_role_required"})
    return user, None


# ---- 層4：決済ページのスクリプトの改ざん検知 ----
_alert_lock = threading.Lock()
_in_mismatch = False  # 不一致が続いている間は通知を1回だけにする（書き換え途中の読み取りで二重に出さない）


def _raise_integrity_alert(observed: str) -> None:
    global _in_mismatch
    with _alert_lock:
        if _in_mismatch:
            return
        _in_mismatch = True
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO security_alerts (alert_kind, detail) VALUES (%s, %s)",
                (
                    "checkout_integrity_mismatch",
                    f"file=static/checkout.js expected={EXPECTED_JS_SHA256[:12] or 'unset'} observed={observed[:12]}",
                ),
            )
    except Exception:
        with _alert_lock:
            _in_mismatch = False
        raise


def verified_checkout_js() -> bytes | None:
    """固定したハッシュと一致したときだけ中身を返す。一致しなければ通知して None（配信しない）。"""
    global _in_mismatch
    try:
        data = CHECKOUT_JS.read_bytes()
        observed = hashlib.sha256(data).hexdigest()
    except OSError:
        data, observed = b"", "unreadable"
    if EXPECTED_JS_SHA256 and hmac.compare_digest(observed, EXPECTED_JS_SHA256):
        with _alert_lock:
            _in_mismatch = False
        return data
    try:
        _raise_integrity_alert(observed)
    except Exception:
        pass  # 通知の記録に失敗しても、配信は止めたままにする（次の照合で再び通知を試みる）
    return None


def _monitor_loop() -> None:
    while True:
        try:
            verified_checkout_js()
        except Exception:
            pass
        time.sleep(MONITOR_INTERVAL_S)


@app.on_event("startup")
def start_monitor() -> None:
    threading.Thread(target=_monitor_loop, name="checkout-integrity-monitor", daemon=True).start()


def sri_value() -> str:
    try:
        return "sha256-" + base64.b64encode(bytes.fromhex(EXPECTED_JS_SHA256)).decode("ascii")
    except ValueError:
        return ""


PAUSED_HTML = """<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>お支払いの一時停止（学習用デモ）</title></head>
<body><h1>お支払いを一時停止しています</h1><p>決済ページの点検中です。</p></body></html>"""


# ---- 画面と API ----
@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_users").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "users_seeded": n}


@app.get("/", response_class=HTMLResponse)
def top_page():
    with db() as conn:
        row = conn.execute("SELECT body_html FROM page_snippets WHERE page_key = 'top'").fetchone()
    extra = html.escape(row["body_html"] if row else "")
    return f"""<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>デモストア（学習用）</title></head>
<body>
<h1>デモストア（学習用・架空データ）</h1>
<div id="lab-top-extra">{extra}</div>
<p><a href="/checkout">お支払いへ進む</a></p>
</body></html>"""


@app.get("/checkout", response_class=HTMLResponse)
def checkout_page():
    if verified_checkout_js() is None:
        return HTMLResponse(status_code=503, content=PAUSED_HTML)
    # 管理画面の枠は決済ページに出さない。スクリプトは自サイトの固定ファイルだけ（SRI 付き）
    return f"""<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>お支払い（学習用デモ）</title></head>
<body>
<h1>お支払い</h1>
<p>架空のデモストアです。実在のカード情報は入力しないでください（試験用番号 4111 1111 1111 1111 を使います）。</p>
<form id="lab-card-form" method="post" action="/api/checkout">
  <label>カード名義 <input name="card_holder" autocomplete="off"></label>
  <label>カード番号 <input name="card_number" inputmode="numeric" autocomplete="off"></label>
  <label>有効期限 <input name="card_exp" placeholder="12/30" autocomplete="off"></label>
  <label>セキュリティコード <input name="card_cvc" inputmode="numeric" autocomplete="off"></label>
  <button type="submit">購入する</button>
</form>
<p id="lab-checkout-result"></p>
<script src="/static/checkout.js" integrity="{sri_value()}"></script>
</body></html>"""


@app.get("/static/checkout.js")
def checkout_js():
    data = verified_checkout_js()
    if data is None:
        return JSONResponse(status_code=503, content={"detail": "checkout_integrity_failed"})
    return Response(content=data, media_type="application/javascript; charset=utf-8")


class CheckoutIn(BaseModel):
    card_holder: str
    card_number: str
    card_exp: str
    card_cvc: str
    amount: int


@app.post("/api/checkout")
def checkout_api(body: CheckoutIn, authorization: str | None = Header(default=None)):
    if verified_checkout_js() is None:
        return JSONResponse(status_code=503, content={"detail": "checkout_paused"})
    number = re.sub(r"[\s-]", "", body.card_number)
    if not re.fullmatch(r"\d{13,19}", number) or not re.fullmatch(r"\d{3,4}", body.card_cvc):
        return JSONResponse(status_code=400, content={"detail": "invalid_card_fields"})
    if not (1 <= body.amount <= 1_000_000) or not body.card_holder.strip():
        return JSONResponse(status_code=400, content={"detail": "invalid_order"})
    with db() as conn:
        user = current_user(conn, authorization)
        row = conn.execute(
            "INSERT INTO orders (user_id, card_holder, card_last4, amount) VALUES (%s, %s, %s, %s) RETURNING order_id",
            (user["user_id"] if user else None, body.card_holder.strip()[:64], number[-4:], body.amount),
        ).fetchone()
    return {"status": "accepted", "order_id": row["order_id"], "card_last4": number[-4:]}


@app.get("/api/account")
def account_get(authorization: str | None = Header(default=None)):
    with db() as conn:
        user = current_user(conn, authorization)
    if user is None:
        return JSONResponse(status_code=401, content={"detail": "authentication_required"})
    return dict(user)


@app.patch("/api/account")
async def account_update(request: Request, authorization: str | None = Header(default=None)):
    with db() as conn:
        user = current_user(conn, authorization)
        if user is None:
            audit(conn, None, "account_update", "user:unknown", "denied_unauthenticated")
            return JSONResponse(status_code=401, content={"detail": "authentication_required"})
        target = f"user:{user['user_id']}"
        try:
            body = await request.json()
        except Exception:
            body = None
        if not isinstance(body, dict) or not body:
            audit(conn, user["user_id"], "account_update", target, "denied_invalid_body")
            return JSONResponse(status_code=400, content={"detail": "invalid_body"})
        # 層1：許可していない項目（role など）が1つでもあれば、ほかの項目も含めて何も変えない
        if any(k not in SELF_UPDATABLE for k in body):
            audit(conn, user["user_id"], "account_update", target, "denied_field_not_allowed")
            return JSONResponse(status_code=400, content={"detail": "field_not_allowed"})
        if any(not isinstance(v, str) or not v.strip() or len(v) > MAX_FIELD_LEN for v in body.values()):
            audit(conn, user["user_id"], "account_update", target, "denied_invalid_value")
            return JSONResponse(status_code=400, content={"detail": "invalid_value"})
        with conn.transaction():
            for col in SELF_UPDATABLE:
                if col in body:
                    conn.execute(
                        sql.SQL("UPDATE lab_users SET {} = %s WHERE user_id = %s").format(sql.Identifier(col)),
                        (body[col].strip(), user["user_id"]),
                    )
        audit(conn, user["user_id"], "account_update", target, "allowed")
        fresh = current_user(conn, authorization)
    return dict(fresh)


@app.get("/admin/api/orders")
def admin_orders(authorization: str | None = Header(default=None)):
    with db() as conn:
        user, err = require_admin(conn, authorization, "admin_orders_list", "orders")
        if err:
            return err
        rows = conn.execute(
            "SELECT o.order_id, o.card_holder, o.card_last4, o.amount, u.email, u.phone "
            "FROM orders o LEFT JOIN lab_users u ON u.user_id = o.user_id ORDER BY o.order_id"
        ).fetchall()
        audit(conn, user["user_id"], "admin_orders_list", "orders", "allowed")
    return {"orders": [dict(r) for r in rows]}


@app.get("/admin/api/snippets")
def admin_snippets(authorization: str | None = Header(default=None)):
    with db() as conn:
        user, err = require_admin(conn, authorization, "admin_snippets_list", "snippets")
        if err:
            return err
        rows = conn.execute("SELECT page_key, body_html FROM page_snippets ORDER BY page_key").fetchall()
        audit(conn, user["user_id"], "admin_snippets_list", "snippets", "allowed")
    return {"snippets": [dict(r) for r in rows]}


@app.put("/admin/api/snippets/{page_key}")
async def admin_snippet_update(page_key: str, request: Request, authorization: str | None = Header(default=None)):
    target = f"snippet:{page_key}" if page_key in KNOWN_PAGES else "snippet:unknown"
    with db() as conn:
        user, err = require_admin(conn, authorization, "admin_snippet_update", target)
        if err:
            return err
        if page_key not in KNOWN_PAGES:
            audit(conn, user["user_id"], "admin_snippet_update", target, "denied_unknown_page")
            return JSONResponse(status_code=404, content={"detail": "unknown_page"})
        # 層2：決済ページの枠は管理画面から変えられない（変更はデプロイの手順だけで行う）
        if page_key in LOCKED_PAGES:
            audit(conn, user["user_id"], "admin_snippet_update", target, "denied_checkout_locked")
            return JSONResponse(status_code=403, content={"detail": "checkout_page_locked"})
        try:
            payload = await request.json()
        except Exception:
            payload = None
        if not isinstance(payload, dict) or not isinstance(payload.get("body_html"), str) or len(payload["body_html"]) > 2000:
            audit(conn, user["user_id"], "admin_snippet_update", target, "denied_invalid_value")
            return JSONResponse(status_code=400, content={"detail": "invalid_value"})
        conn.execute(
            "INSERT INTO page_snippets (page_key, body_html, updated_by, updated_at) VALUES (%s, %s, %s, now()) "
            "ON CONFLICT (page_key) DO UPDATE SET body_html = EXCLUDED.body_html, "
            "updated_by = EXCLUDED.updated_by, updated_at = now()",
            (page_key, payload["body_html"], user["user_id"]),
        )
        audit(conn, user["user_id"], "admin_snippet_update", target, "allowed")
    return {"page_key": page_key, "status": "updated"}
