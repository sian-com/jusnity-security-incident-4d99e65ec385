"""学習用デモストア（架空データのみ）。main ブランチ＝脆弱な構成。

教材として意図的に次の穴を残している（実在のシステムの再現ではない）。
  1. 会員情報の更新 API が権限を表す role 列まで書き換えられる（管理者権限の取得）
  2. 管理画面の「追加表示枠」で決済ページに任意のスクリプトを差し込める。CSP も無い
  3. 管理操作・権限変更の記録を残さず、アプリ用 DB ロールは記録を消せる
  4. 決済ページのスクリプト（static/checkout.js）が書き換えられても気付かない
"""
import os
import pathlib
import re

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from psycopg import sql
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-lab-d179-store"
VARIANT = "vulnerable-main"
STATIC_DIR = pathlib.Path(__file__).resolve().parent / "static"

app = FastAPI(title="demo store lab (vulnerable)")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# 不具合：利用者が自分で変えてよい列の一覧に、権限を表す role まで入っている
UPDATABLE_COLUMNS = ("display_name", "phone", "role")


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


def require_admin(conn, authorization: str | None):
    user = current_user(conn, authorization)
    if user is None:
        return None, JSONResponse(status_code=401, content={"detail": "authentication_required"})
    if user["role"] != "admin":
        return user, JSONResponse(status_code=403, content={"detail": "admin_role_required"})
    return user, None


def snippet(conn, page_key: str) -> str:
    row = conn.execute("SELECT body_html FROM page_snippets WHERE page_key = %s", (page_key,)).fetchone()
    return row["body_html"] if row else ""


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_users").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "users_seeded": n}


@app.get("/", response_class=HTMLResponse)
def top_page():
    with db() as conn:
        extra = snippet(conn, "top")
    return f"""<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>デモストア（学習用）</title></head>
<body>
<h1>デモストア（学習用・架空データ）</h1>
<div id="lab-top-extra">{extra}</div>
<p><a href="/checkout">お支払いへ進む</a></p>
</body></html>"""


@app.get("/checkout", response_class=HTMLResponse)
def checkout_page():
    with db() as conn:
        extra = snippet(conn, "checkout")
    # 不具合：管理画面で入れた HTML をそのまま決済ページに出す。CSP ヘッダーも付けない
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
<div id="lab-checkout-extra">{extra}</div>
<script src="/static/checkout.js"></script>
</body></html>"""


class CheckoutIn(BaseModel):
    card_holder: str
    card_number: str
    card_exp: str
    card_cvc: str
    amount: int


@app.post("/api/checkout")
def checkout_api(body: CheckoutIn, authorization: str | None = Header(default=None)):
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
    try:
        body = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"detail": "invalid_json"})
    if not isinstance(body, dict):
        return JSONResponse(status_code=400, content={"detail": "invalid_json"})
    with db() as conn:
        user = current_user(conn, authorization)
        if user is None:
            return JSONResponse(status_code=401, content={"detail": "authentication_required"})
        updates = {k: v for k, v in body.items() if k in UPDATABLE_COLUMNS and isinstance(v, str)}
        if not updates:
            return JSONResponse(status_code=400, content={"detail": "no_updatable_fields"})
        for col, value in updates.items():
            conn.execute(
                sql.SQL("UPDATE lab_users SET {} = %s WHERE user_id = %s").format(sql.Identifier(col)),
                (value, user["user_id"]),
            )
        fresh = current_user(conn, authorization)
    return dict(fresh)


@app.get("/admin/api/orders")
def admin_orders(authorization: str | None = Header(default=None)):
    with db() as conn:
        _, err = require_admin(conn, authorization)
        if err:
            return err
        rows = conn.execute(
            "SELECT o.order_id, o.card_holder, o.card_last4, o.amount, u.email, u.phone "
            "FROM orders o LEFT JOIN lab_users u ON u.user_id = o.user_id ORDER BY o.order_id"
        ).fetchall()
    return {"orders": [dict(r) for r in rows]}


@app.get("/admin/api/snippets")
def admin_snippets(authorization: str | None = Header(default=None)):
    with db() as conn:
        _, err = require_admin(conn, authorization)
        if err:
            return err
        rows = conn.execute("SELECT page_key, body_html FROM page_snippets ORDER BY page_key").fetchall()
    return {"snippets": [dict(r) for r in rows]}


class SnippetIn(BaseModel):
    body_html: str


@app.put("/admin/api/snippets/{page_key}")
def admin_snippet_update(page_key: str, body: SnippetIn, authorization: str | None = Header(default=None)):
    with db() as conn:
        user, err = require_admin(conn, authorization)
        if err:
            return err
        if page_key not in ("top", "checkout"):
            return JSONResponse(status_code=404, content={"detail": "unknown_page"})
        # 不具合：決済ページの枠も管理者なら誰でも任意の HTML／スクリプトに変えられる
        conn.execute(
            "INSERT INTO page_snippets (page_key, body_html, updated_by, updated_at) VALUES (%s, %s, %s, now()) "
            "ON CONFLICT (page_key) DO UPDATE SET body_html = EXCLUDED.body_html, "
            "updated_by = EXCLUDED.updated_by, updated_at = now()",
            (page_key, body.body_html[:4000], user["user_id"]),
        )
    return {"page_key": page_key, "status": "updated"}
