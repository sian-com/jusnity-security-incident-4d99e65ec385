# jusnity-security-incident-4d99e65ec385

環境機器株式会社が運営する通販サイト「虫退治.com（虫退治ドットコム）」について公表した「[弊社が運営する「虫退治.com」への不正アクセスによる個人情報漏えいに関するお詫びとお知らせ](https://www.mushi-taiji.com/news/202611/index.html)」（2026年11月16日）と、2026年8月22日の速報「[不正アクセスによるお客様情報漏えいの可能性に関するお詫びとお知らせ](https://web.archive.org/web/20260826212826/https://www.semco.net/news/detail/12790)」（元の URL は現在 404 のため Internet Archive の保存版）で示された構造（システムの一部の脆弱性を突いた不正アクセス → 管理者権限の不正取得〔速報時点の判断〕 → 決済ページへの不正なプログラムの設置・ペイメントアプリケーションの改ざん → 外部送信の有無を記録から確かめられない）を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[https://jusnity.shian.space/blog/security-incident-4d99e65ec385/](https://jusnity.shian.space/blog/security-incident-4d99e65ec385/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**であり、環境機器株式会社および「虫退治.com」と提携・認定・公式の関係にはありません。
> - 公式発表は、脆弱性があったシステムの製品名・バージョン・CVE、不正なプログラムの仕組み（何をどこへ送ったか）、管理者権限を取られた経路を公表していません。本ラボはそれらを推測・特定するものではなく、**教材用に自作した小さなデモストア**で「公表された構造」を置き換えたものです。既知の製品の脆弱性（CVE）を突くコードは含みません。
> - 第三者が管理するシステムへ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報・カード情報・認証情報を投入しないでください（カード番号は試験用番号 `4111 1111 1111 1111` だけを使います）。
> - 教材用のデモ資格情報（固定トークン・固定 DB パスワード）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワークに接続された端末で `main` ブランチを実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では `127.0.0.1` に限定した公開ポートへ同じ L2 セグメントの他端末から届く場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## ブランチ構成（演習用）

| ブランチ | 中身 | 用途 |
|---|---|---|
| `main` | **脆弱な構成のみ** ＋ `scripts/reproduce.sh` | 穴の再現と、人または AI エージェントによる多層修正の練習（解答なし） |
| `solution`（現在） | **多層修正済みの構成** ＋ `scripts/verify_fixed.sh` | 修正後の答え合わせ用（`git checkout solution` で確認） |

## 構成図（`solution` ブランチ）

```text
[ブラウザ／検証スクリプト]
   │
   └──▶ [nginx gateway 127.0.0.1:24220] ─(frontend)─▶ [FastAPI デモストア uid 10001] ─(backend, internal)─▶ [PostgreSQL lab_store]
          層1 PATCH /api/account は display_name・phone だけ。role などを含む要求は全体を 400。DB でも role 列は更新不可
          層2 checkout 枠の更新は 403、決済ページに枠を出さない。CSP（script-src/connect-src/form-action 'self'）＋ SRI
          層3 権限変更の試みと管理 API の利用を許可・拒否とも admin_audit_logs へ。アプリ用ロールは記録表に追記だけ
          層4 checkout.js を固定 SHA-256（CHECKOUT_JS_SHA256）と配信ごと・2秒ごとに照合。不一致なら 503 と security_alerts 1件
```

## `solution` で行った修正（層ごと）

| 層 | 変更したファイル | 修正の中身 | `verify_fixed.sh` で確かめること |
|---|---|---|---|
| 1 権限昇格 | `app/main.py`、`db/init.sql` | 会員が変えてよい列を `display_name`・`phone` の許可リストに限定し、許可外の項目が1つでもあれば何も変えずに `400 field_not_allowed`。DB でもアプリ用ロールの `UPDATE` を2列だけに限定 | `role`・`api_token` の変更が 400、会員の管理 API は 403、DB の `role` 更新が `42501`、通常の表示名変更は 200 |
| 2 決済ページ | `app/main.py` | `checkout` 枠の更新は管理者でも `403 checkout_page_locked`。決済ページに枠を出さず、自サイトの `checkout.js` 1本だけを SRI 付きで読む。全応答に CSP、決済ページと API に `Cache-Control: no-store`。トップの枠はエスケープして文字として出す | 差し込みが DB にも画面にも残らない、CSP の各指示、スクリプトが1本で SRI が一致、購入と管理画面の一覧は動く |
| 3 記録 | `app/main.py`、`db/init.sql`、`docker-compose.yml`、`app/Dockerfile`、`gateway/nginx.conf` | 権限変更の試みと管理 API の利用（許可・拒否・未認証）を、トークン・カード番号・入力内容を含めずに `admin_audit_logs` へ1件ずつ記録。アプリ用ロールは記録表に `INSERT` だけ。API は Compose 内部だけに置き非 root（uid 10001）で実行、DB は外部に出ない内部ネットワークへ、ゲートウェイで要求サイズ上限（`client_max_body_size 16k`）を設定 | 11件の要求が1対1で記録される、秘密が記録に入らない、記録表の削除・書き換え・読み取りが `42501`、公開ポートはゲートウェイの `127.0.0.1` だけ、API は非 root |
| 4 改ざん検知 | `app/main.py`、`app/Dockerfile`、`docker-compose.yml` | `checkout.js` を root 所有・読み取り専用にし、デプロイ時に固定した SHA-256 と配信のたびと2秒ごとに照合。不一致の間は `/checkout`・`/static/checkout.js`・`/api/checkout` を 503 にし、`security_alerts` に1件だけ通知 | 改ざん前は通知0件（誤検知なし）、アプリのユーザーはファイルを書けない、改ざん後は3つとも 503 で通知1件、元に戻すと決済ページが戻る |

`checkout.js` を正規に変えるときは、新しいファイルの SHA-256（`shasum -a 256 app/static/checkout.js`）を `docker-compose.yml` の `CHECKOUT_JS_SHA256` と `scripts/verify_fixed.sh` の `EXPECTED_JS_SHA256` に入れ直してから再ビルドします。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **原因（2026年11月16日の詳細報告）**：「虫退治.com」のシステムの一部の脆弱性をついた第三者の不正アクセスにより、ペイメントアプリケーションの改ざんが行われた。製品名・バージョン・CVE は公表されていない | 自作の FastAPI デモストア。脆弱性の種類は公表されていないため、教材として「会員情報の更新 API が許可していない列まで書き換える（一括代入）」を置いた（**層1**） |
| **管理者権限（2026年8月22日の速報だけ）**：システムの一部に存在した脆弱性が悪用され、管理者権限が不正に取得されたものと「現時点では判断」している。11月16日の詳細報告には管理者権限の記載がない | 一般会員が `PATCH /api/account` に `{"role":"admin"}` を送ると管理者になり、他の会員の注文一覧を読める構成（**層1**）。経路は教材の創作 |
| **結果**：速報とトップページの告知は「決済ページに不正なプログラムが設置されていた」、詳細報告は「ペイメントアプリケーションの改ざん」と書く。不正なプログラムが何をどこへ送ったかは公表されていない | 管理画面の「追加表示枠」で決済ページに任意の `<script>` を出せる構成と CSP の欠如（**層2**）。決済ページのスクリプトファイル `app/static/checkout.js` を書き換えても検知されない構成（**層4**）。再現で差し込むのは何もしない目印だけ |
| **記録の限界（速報）**：当社サーバーの記録からは、情報が実際に外部へ送信されたか否かを確認できない | 教材として「管理操作・権限変更の記録 `admin_audit_logs` を残さない」「アプリ用 DB ロールが記録表を削除・書き換えできる」構成を置いた（**層3**）。公式発表は記録の中身や保管方法を公表していない |
| **再発防止**：調査結果を踏まえてシステムのセキュリティ対策および監視体制の強化を行う（具体的な項目は公表されていない） | 教材として、層1〜4 の修正（列の許可リスト、決済ページの固定と CSP、記録と記録表の権限分離、スクリプトのハッシュ照合と改ざん時の停止・通知）を `solution` に置いた。**公式発表の対策内容そのものではありません** |
| **影響**：2026年8月11日〜8月18日の期間、個人情報 15 名（件）、うちクレジットカード情報 6 名（件）が漏えいした可能性。購入にいたらなかった入力者のカード情報も流出した可能性があるが特定できていない | ラボの利用者は架空の3名（管理 担当、山田 太郎、佐藤 花子。`@example.invalid`、`090-0000-00xx`）。人数・期間は再現しない |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `24220`）で変えられます（`.env` ではなくシェルの環境変数で Compose とスクリプトの両方に渡してください）。

## 演習の手順

このブランチは修正済みの構成です。穴の再現と修正の練習は `main` ブランチで行ってください。

### 1. 脆弱な構成を起動して穴を再現する（`main` ブランチ）

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`ALL VULNERABILITY REPRODUCTION CHECKS PASSED` と出れば、4つの穴がすべて再現しています。`solution` の構成に `main` の `reproduce.sh` を当てると、層1の段階で失敗して終わります（攻撃が成り立たない）。

### 2. 4つの層を修正する

1. **層1 権限昇格（管理者権限の取得）**：`PATCH /api/account` で会員が変えてよいのは `display_name` と `phone` だけにし、`role` など許可していない項目を含む要求は全体を `400` で拒否すること。会員は管理 API（`/admin/api/...`）を引き続き使えない（`403`）こと。DB 側でもアプリ用ロールが `lab_users.role` を書き換えられないようにすること。
2. **層2 決済ページへの差し込み防止**：管理者であっても決済ページ（`/checkout`）に任意の HTML・スクリプトを出せないようにすること（`checkout` 枠の更新は拒否し、決済ページには出さない）。`/checkout` に、外部スクリプトとインラインスクリプトを読ませず、送信先を自サイトに限る `Content-Security-Policy`（`script-src 'self'`、`connect-src 'self'`、`form-action 'self'` など）を付けること。トップの枠は文字として（エスケープして）表示すること。
3. **層3 記録**：権限変更の試み（許可・拒否）と管理 API の利用（許可・拒否・未認証）を、トークンやカード番号を含めずに `admin_audit_logs` に1件ずつ記録すること。アプリ用 DB ロールは `admin_audit_logs` と `security_alerts` に追記だけでき、削除・書き換えはできない（SQLSTATE `42501`）こと。
4. **層4 改ざん検知（監視）**：決済ページのスクリプト `checkout.js` を、配信のたびに事前に固定した SHA-256 と照合し、一致しないときは配信せず（`/checkout` と `/static/checkout.js` を `503`）、`security_alerts` に通知を1件記録すること。改ざんされていない間は通知を出さないこと。

### 3. 停止・ブランチ切り替え・答え合わせ

`main` と `solution` は Compose のプロジェクト名を分けています（`jusnity-lab-d179-main`／`jusnity-lab-d179-solution`）。**ブランチを切り替える前に、必ず今のブランチで `docker compose down -v` を実行してポートとボリュームを解放してください**。

```bash
docker compose down -v
git checkout solution
docker compose up -d --build
./scripts/verify_fixed.sh
docker compose down -v
```

`ALL FIXED VERIFICATION CHECKS PASSED` と出れば、4つの層の修正と正常な操作がすべて確かめられています。どれか1つの層の修正を戻すと、その層の検査で `FAIL` になります。

## 関連リンク（Jusnity）

- 解説記事：[https://jusnity.shian.space/blog/security-incident-4d99e65ec385/](https://jusnity.shian.space/blog/security-incident-4d99e65ec385/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
