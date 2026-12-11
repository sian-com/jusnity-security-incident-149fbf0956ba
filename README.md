# jusnity-security-incident-149fbf0956ba

株式会社リンクステーションが公表した「不正アクセスによるGETTIIS会員情報の漏えいに関するお詫びとお知らせ」（[第一報 2026/10/19](https://www.gettiis.jp/notice/detail/40)、[第二報 2026/10/20](https://www.gettiis.jp/notice/detail/42)、[最終報 2026/11/4](https://www.gettiis.jp/notice/detail/47)）で示された構造――主催者向けサービスの一部機能の脆弱性を悪用されて不正なプログラムが実行され、購入者向けサービスの会員情報が取得された――を、ローカル環境（`127.0.0.1`）で再現・修正演習できる非公式の学習用リポジトリです。

解説記事：[https://jusnity.shian.space/blog/security-incident-149fbf0956ba/](https://jusnity.shian.space/blog/security-incident-149fbf0956ba/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。株式会社リンクステーションとは提携・認定・公式の関係にありません。
> - 公式発表に書かれていない点（脆弱性の種類・CVE・該当機能、不正なプログラムの中身と送り込み方、主催者向けサービスから会員情報へ届いた経路、使用言語・DB製品・権限やネットワークの分け方、修正の中身）は**推測で再現していません**。教材用に創作した最小構成で置き換えています。本リポジトリの実装は実際のシステムの再現・特定ではありません。
> - 第三者が管理するシステムへ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報や認証情報を投入しないでください。データはすべて架空です（山田 太郎、東京都サンプル区、`090-0000-00xx`、`@example.invalid`）。
> - 教材用のデモ資格情報（固定トークン・固定DBパスワード）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワークに接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では `127.0.0.1` に出した公開ポートへ同じ L2 セグメントの他端末から届く場合があるため、旧版では隔離された演習環境でのみ実行してください）。
> - 起動中は不審な外部サイトをブラウザで閲覧しないでください（ブラウザ経由でローカルのポートへ要求を送られる可能性があるため）。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## ブランチ構成（演習用）

| ブランチ | 中身 | 用途 |
|---|---|---|
| `main`（脆弱性） | **脆弱性のある構成のみ**＋`scripts/reproduce.sh` | 問題の再現と、人またはAIエージェントによる多層修正の練習（解答なし） |
| `solution`（解答） | **多層修正済みの構成**＋`scripts/verify_fixed.sh` | 修正後の答え合わせ（`git checkout solution` で確認） |

## 構成図（`main` ブランチ）

```text
[主催者（tok_org_alpha / tok_org_bravo）]      [購入者（会員登録・ログイン）]
              │                                         │
              └──────────▶ [Nginx gateway 127.0.0.1:23000] ◀┘
                             │ /organizer/...        │ /member/...
                             ▼                       ▼
                   [organizer_api (FastAPI)]   [member_api (FastAPI)]
                     ・カスタム集計が送られた      ・英数字6〜16文字しか使えない
                       SQL 文をそのまま実行        ・ソルトなし SHA-256 で保存
                     ・監査記録なし
                             │ lab_organizer_app      │ lab_member_app
                             │ (SUPERUSER)            │
                             ▼                       ▼
                   [PostgreSQL lab_ticketing：lab_events / lab_ticket_sales /
                    lab_members / lab_member_credentials / lab_audit_events]
```

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| 原因：最終報（2026/11/4）は「今回の不正アクセスは、「Gettii-Lite」の一部機能に存在した脆弱性を第三者が悪用し、不正なプログラムを実行したことによるものです。」と書く。脆弱性の種類・機能名・不正なプログラムの中身は公表されていない | **機能層**：主催者向けポータルの「カスタム集計」`POST /organizer/api/reports/custom` が、主催者の送った SQL 文（教材上の「集計プログラム」）をそのままアプリの DB 接続で実行する。他の主催者の精算メモや会員表まで読める |
| 経路：最終報の注記では「Gettii-Lite」は主催者向けの公演登録サービス、「GETTIIS」はお客様向けのチケット購入サービス。主催者向けサービスの脆弱性から購入者向けサービスの会員情報が取得された。どう届いたか（DB の共有・権限・ネットワーク）は公表されていない。別環境で運用する「Gettii」「Gettii-EC」は影響が確認されていない | **分離層**：主催者側と購入者側が同じ DB を使い、主催者側の接続ロール `lab_organizer_app` が `SUPERUSER` で会員表・資格情報表を読める |
| 漏えいした情報（第二報・最終報、各情報項目の件数で合計人数ではない）：会員ID 317,971件、ハッシュ化されたパスワード 311,451件、クレジットカード関連情報 29,515件、氏名 309,759件、性別 5,900件、生年月日 5,192件、郵便番号 489件、電話番号 309,668件、メールアドレス 311,426件。パスワードはハッシュ化して保存していた。10/20 20時に会員パスワードの設定条件を 8～64文字・記号も使えるよう変更した（パスワード変更方法のお知らせの追記）。ハッシュの方式は公表されていない | **資格情報層**（教材用に足した関連対策）：`main` は英数字6〜16文字しか受け付けず、ソルトなし SHA-256 で保存する（同じパスワードは同じハッシュになる）。`solution` は 8〜64文字・記号可にし、会員ごとのソルト付き PBKDF2 で保存する。実際のハッシュ方式を示すものではない |
| 検知と対応：2026/10/18 に不審なアクセスを確認し調査を開始。不正取得は同日午前0時頃から午前7時頃。最終報は関連するシステムの点検・安全対策の実施と、安全管理の徹底および監視の継続を挙げる。監視の仕組みの中身は公表されていない | **監視層**（教材用に足した関連対策）：監査表 `lab_audit_events` を用意し、`main` では主催者の集計の実行・拒否が何も記録されない。`solution` で許可・拒否の両方を、個人情報を含めずに記録する |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `23000`）で変更できます。`.env` ではなくシェルの環境変数で Compose とスクリプトの両方に渡してください。
- スクリプトは ready を最大約40秒待ち、このラボの識別子（`jusnity-ticketing-lab`）が返らなければ終了コード 1 で止まります。期待と違う結果が1件でもあれば終了コード 1 です。

## 演習の手順

### 1. 脆弱性のある構成を起動して問題を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

### 2. 4つの層を修正する

1. **機能層**：`POST /organizer/api/reports/custom` で、送られたプログラム（SQL 文）をそのまま実行しないこと。他の主催者の公演（精算メモ）や会員表を読めないようにし、自分の公演の固定レポート `GET /organizer/api/events/{event_id}/sales` は従来どおり使えること。
2. **分離層**：主催者側の接続ロール `lab_organizer_app` を非スーパーユーザーにし、購入者側の `lab_members`・`lab_member_credentials` を読めない（権限エラー SQLSTATE `42501`）ようにすること。主催者の業務に要る表（`lab_events`・`lab_ticket_sales`）は読めること。
3. **資格情報層**：会員パスワードを 8〜64文字・半角英数字と記号で受け付け、範囲外は拒否すること。会員ごとのソルトと反復を使う方式（PBKDF2・scrypt・bcrypt・argon2 など）で保存し、既存会員を含めてログインできること。
4. **監視層**：主催者の集計・レポートの実行と拒否（他の主催者の公演、カスタム集計の拒否など）を、個人情報を含めずに `lab_audit_events`（`actor`, `action`, `target`, `decision`, `row_count`）へ記録すること。

> `db/init.sql` やパスワード保存方式を変更したあとは、`docker compose down -v` で DB ボリュームを初期化してから `docker compose up -d --build` で起動し直してください（既存ボリュームが残っていると `init.sql` や初期会員の再登録が走りません）。

### 3. 停止・ブランチ切り替え・答え合わせ

`main` と `solution` は Compose のプロジェクト名を分けています（`jusnity-lab-d118-main` / `jusnity-lab-d118-solution`）。**ブランチを切り替える前に、必ず今のブランチで `docker compose down -v` を実行してポートとボリュームを解放してください。**

```bash
docker compose down -v
git checkout solution
docker compose up -d --build
./scripts/verify_fixed.sh
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[https://jusnity.shian.space/blog/security-incident-149fbf0956ba/](https://jusnity.shian.space/blog/security-incident-149fbf0956ba/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ](https://jusnity.shian.space/contact/)
