-- 学習用デモストア（架空データのみ）。solution ブランチ＝多層修正済みの構成。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

CREATE TABLE lab_users (
    user_id      INTEGER PRIMARY KEY,
    email        TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    phone        TEXT NOT NULL,
    role         TEXT NOT NULL CHECK (role IN ('customer', 'admin')),
    api_token    TEXT NOT NULL UNIQUE
);

-- 管理画面から編集できる「追加表示枠」（ページごとの任意 HTML）
CREATE TABLE page_snippets (
    page_key   TEXT PRIMARY KEY CHECK (page_key IN ('top', 'checkout')),
    body_html  TEXT NOT NULL DEFAULT '',
    updated_by INTEGER REFERENCES lab_users(user_id),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 注文。カード番号は末尾4桁だけを持つ（セキュリティコードは持たない）
CREATE TABLE orders (
    order_id    SERIAL PRIMARY KEY,
    user_id     INTEGER REFERENCES lab_users(user_id),
    card_holder TEXT NOT NULL,
    card_last4  TEXT NOT NULL,
    amount      INTEGER NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 管理操作・権限変更の記録（層3：アプリは追記だけできる）
CREATE TABLE admin_audit_logs (
    log_id        SERIAL PRIMARY KEY,
    actor_user_id INTEGER,
    action        TEXT NOT NULL,
    target_ref    TEXT NOT NULL,
    decision      TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 決済ページの改ざん検知の通知（層4：アプリは追記だけできる）
CREATE TABLE security_alerts (
    alert_id   SERIAL PRIMARY KEY,
    alert_kind TEXT NOT NULL,
    detail     TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_users (user_id, email, display_name, phone, role, api_token) VALUES
    (1, 'admin@example.invalid',        '管理 担当', '090-0000-0010', 'admin',    'tok_admin_demo'),
    (2, 'taro.yamada@example.invalid',  '山田 太郎', '090-0000-0011', 'customer', 'tok_customer_yamada'),
    (3, 'hanako.sato@example.invalid',  '佐藤 花子', '090-0000-0012', 'customer', 'tok_customer_sato');

INSERT INTO page_snippets (page_key, body_html, updated_by) VALUES
    ('top',      '<p>サンプルストアへようこそ（学習用デモ）</p>', 1),
    ('checkout', '', 1);

INSERT INTO orders (user_id, card_holder, card_last4, amount) VALUES
    (2, 'TARO YAMADA',  '1111', 3300),
    (3, 'HANAKO SATO',  '4242', 1200);

-- アプリ用ロールは必要な操作だけ（層1：role 列は書き換え不可／層3：記録表は追記だけ）
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO lab_app;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM lab_app;
GRANT SELECT ON lab_users TO lab_app;
GRANT UPDATE (display_name, phone) ON lab_users TO lab_app;
GRANT SELECT, INSERT, UPDATE ON page_snippets TO lab_app;
GRANT SELECT, INSERT ON orders TO lab_app;
GRANT INSERT ON admin_audit_logs, security_alerts TO lab_app;
GRANT USAGE ON SEQUENCE orders_order_id_seq, admin_audit_logs_log_id_seq, security_alerts_alert_id_seq TO lab_app;
