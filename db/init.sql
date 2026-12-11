-- 教材用の架空データ。実在の人物・会社・サービスとは関係ありません。
-- 修正済みの構成：主催者側と購入者側で DB ロールを分け、どちらも非スーパーユーザーにする。
-- 主催者側のロールは主催者の業務に要る表だけ、購入者側のロールは会員の表だけを扱える。

CREATE ROLE lab_organizer_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD 'lab_org_demo_pass';
CREATE ROLE lab_member_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD 'lab_member_demo_pass';

REVOKE ALL ON DATABASE lab_ticketing FROM PUBLIC;
GRANT CONNECT ON DATABASE lab_ticketing TO lab_organizer_app, lab_member_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- 購入者向け会員サービスの表
CREATE SEQUENCE lab_member_code_seq START 5;

CREATE TABLE lab_members (
    member_id   BIGSERIAL PRIMARY KEY,
    member_code TEXT NOT NULL UNIQUE,
    full_name   TEXT NOT NULL,
    email       TEXT NOT NULL UNIQUE,
    phone       TEXT NOT NULL,
    address     TEXT NOT NULL,
    card_hint   TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_member_credentials (
    member_id     BIGINT PRIMARY KEY REFERENCES lab_members(member_id),
    password_hash TEXT NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 主催者向けポータルの表
CREATE TABLE lab_events (
    event_id        INTEGER PRIMARY KEY,
    organizer_id    TEXT NOT NULL,
    title           TEXT NOT NULL,
    event_date      DATE NOT NULL,
    settlement_note TEXT NOT NULL
);

CREATE TABLE lab_ticket_sales (
    sale_id    BIGSERIAL PRIMARY KEY,
    event_id   INTEGER NOT NULL REFERENCES lab_events(event_id),
    member_id  BIGINT NOT NULL REFERENCES lab_members(member_id),
    quantity   INTEGER NOT NULL,
    amount_yen INTEGER NOT NULL,
    sold_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 監視・監査用の表（主催者側アプリが操作の許可・拒否を追記する）
CREATE TABLE lab_audit_events (
    audit_id   BIGSERIAL PRIMARY KEY,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    target     TEXT NOT NULL,
    decision   TEXT NOT NULL,
    row_count  INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_members (member_code, full_name, email, phone, address, card_hint) VALUES
    ('M-0001', '山田 太郎', 'taro.yamada@example.invalid',  '090-0000-0011', '東京都サンプル区1-1-1', 'enc:card-hint-demo-0001'),
    ('M-0002', '佐藤 花子', 'hanako.sato@example.invalid',  '090-0000-0012', '東京都サンプル区2-2-2', NULL),
    ('M-0003', '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0013', '東京都サンプル区3-3-3', 'enc:card-hint-demo-0003'),
    ('M-0004', '伊藤 美咲', 'misaki.ito@example.invalid',   '090-0000-0014', '東京都サンプル区4-4-4', NULL);

INSERT INTO lab_events (event_id, organizer_id, title, event_date, settlement_note) VALUES
    (501, 'org_alpha', 'サンプル公演A', '2027-01-16', '精算メモ-ALPHA-501'),
    (502, 'org_alpha', 'サンプル公演B', '2027-02-20', '精算メモ-ALPHA-502'),
    (503, 'org_bravo', 'サンプル公演C', '2027-03-13', '精算メモ-BRAVO-503');

INSERT INTO lab_ticket_sales (event_id, member_id, quantity, amount_yen) VALUES
    (501, 1, 1, 5000),
    (501, 2, 2, 10000),
    (501, 3, 1, 5000),
    (503, 2, 1, 7000),
    (503, 4, 1, 7000);

-- 購入者側：会員の表の読み取りと新規登録だけ（更新・削除は与えない）
GRANT SELECT, INSERT ON lab_members, lab_member_credentials TO lab_member_app;
GRANT USAGE, SELECT ON SEQUENCE lab_members_member_id_seq, lab_member_code_seq TO lab_member_app;

-- 主催者側：公演と販売の表を読むことと、監査表へ追記することだけ。
-- 会員表・資格情報表には何の権限も与えない（読むと SQLSTATE 42501）。
-- 監査表は追記だけで、読み取り・書き換え・削除はできない。
GRANT SELECT ON lab_events, lab_ticket_sales TO lab_organizer_app;
GRANT INSERT ON lab_audit_events TO lab_organizer_app;
GRANT USAGE ON SEQUENCE lab_audit_events_audit_id_seq TO lab_organizer_app;
