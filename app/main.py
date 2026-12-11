"""教材用の小さなチケット販売デモ（主催者向けポータル＋購入者向け会員サービス）。

同じイメージを LAB_COMPONENT=organizer / member で2つのサービスとして起動する。
実在するシステムの再現ではなく、公表された「事業者向けサービスの一部機能の脆弱性から
利用者向けサービスの会員情報に届いた」という構造を教材として創作したもの。
"""
import hashlib
import hmac
import os
import re
import secrets
from datetime import date, datetime
from decimal import Decimal

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE = "jusnity-ticketing-lab"
VARIANT = "hardened-solution"
COMPONENT = os.environ.get("LAB_COMPONENT", "organizer")
DB_URL = os.environ["DATABASE_URL"]

# 教材用の固定トークン（デモ専用。実在の認証情報ではない）
ORGANIZER_TOKENS = {"tok_org_alpha": "org_alpha", "tok_org_bravo": "org_bravo"}

# 既存会員の初期パスワード（デモ専用）
SEED_PASSWORDS = {
    "M-0001": "demoPass0001",
    "M-0002": "demoPass0002",
    "M-0003": "demoPass0003",
    "M-0004": "demoPass0004",
}

app = FastAPI(title="lab ticketing demo", docs_url=None, redoc_url=None, openapi_url=None)


def db(autocommit: bool = True):
    return psycopg.connect(DB_URL, row_factory=dict_row, autocommit=autocommit)


def to_jsonable(v):
    if isinstance(v, (datetime, date)):
        return v.isoformat()
    if isinstance(v, Decimal):
        return int(v) if v == v.to_integral_value() else float(v)
    return v


def audit(actor: str, action: str, target: str, decision: str, row_count: int = 0) -> None:
    # 修正：主催者の操作を記録する（個人情報・プログラム本文・トークンは入れない）
    with db() as conn:
        conn.execute(
            "INSERT INTO lab_audit_events (actor, action, target, decision, row_count) VALUES (%s, %s, %s, %s, %s)",
            (actor, action, target, decision, row_count),
        )


def organizer_of(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        audit("anonymous", "authenticate", "organizer_api", "deny")
        raise HTTPException(status_code=401, detail="authentication_required")
    org = ORGANIZER_TOKENS.get(authorization[len("Bearer "):].strip())
    if not org:
        audit("anonymous", "authenticate", "organizer_api", "deny")
        raise HTTPException(status_code=401, detail="authentication_required")
    return org


# ---------------------------------------------------------------------------
# 資格情報（購入者向け会員サービス）
# ---------------------------------------------------------------------------
# 修正：8〜64文字。半角英字・数字に加えて記号（空白を除く ASCII 印字可能文字）を受け付ける
PASSWORD_RULE = re.compile(r"^[\x21-\x7e]{8,64}$")
PBKDF2_ITERATIONS = 600_000
DUMMY_HASH = f"pbkdf2_sha256${PBKDF2_ITERATIONS}${'00' * 16}${'00' * 32}"


def hash_password(password: str) -> str:
    # 修正：会員ごとのランダムなソルト＋反復回数を持つ PBKDF2-HMAC-SHA256
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, dk_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), dk_hex)


def seed_credentials() -> int:
    with db() as conn:
        rows = conn.execute(
            "SELECT m.member_id, m.member_code FROM lab_members m "
            "LEFT JOIN lab_member_credentials c ON c.member_id = m.member_id WHERE c.member_id IS NULL"
        ).fetchall()
        for r in rows:
            pw = SEED_PASSWORDS.get(r["member_code"])
            if pw:
                conn.execute(
                    "INSERT INTO lab_member_credentials (member_id, password_hash) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                    (r["member_id"], hash_password(pw)),
                )
        return conn.execute("SELECT count(*) AS n FROM lab_member_credentials").fetchone()["n"]


@app.on_event("startup")
def on_startup():
    if COMPONENT == "member":
        seed_credentials()


class RegisterBody(BaseModel):
    email: str
    password: str
    full_name: str


class LoginBody(BaseModel):
    email: str
    password: str


class CustomReportBody(BaseModel):
    program: str


# ---------------------------------------------------------------------------
# 共通
# ---------------------------------------------------------------------------
@app.get("/ready")
def ready():
    return {"service": SERVICE, "component": COMPONENT, "variant": VARIANT}


# ---------------------------------------------------------------------------
# 購入者向け会員サービス（member）
# ---------------------------------------------------------------------------
if COMPONENT == "member":

    @app.get("/member/api/ready")
    def member_ready():
        with db() as conn:
            n = conn.execute("SELECT count(*) AS n FROM lab_member_credentials").fetchone()["n"]
        return {"service": SERVICE, "component": COMPONENT, "variant": VARIANT, "credentials_seeded": n}

    @app.post("/member/api/register", status_code=201)
    def register(body: RegisterBody):
        if not PASSWORD_RULE.fullmatch(body.password):
            raise HTTPException(status_code=400, detail="password_policy")
        if "@" not in body.email or len(body.email) > 200 or not body.full_name.strip():
            raise HTTPException(status_code=400, detail="invalid_input")
        with db(autocommit=False) as conn:
            try:
                row = conn.execute(
                    "INSERT INTO lab_members (member_code, full_name, email, phone, address) "
                    "VALUES ('M-' || lpad(nextval('lab_member_code_seq')::text, 4, '0'), %s, %s, '', '') "
                    "RETURNING member_id, member_code",
                    (body.full_name.strip(), body.email.strip().lower()),
                ).fetchone()
            except psycopg.errors.UniqueViolation:
                raise HTTPException(status_code=409, detail="already_registered")
            conn.execute(
                "INSERT INTO lab_member_credentials (member_id, password_hash) VALUES (%s, %s)",
                (row["member_id"], hash_password(body.password)),
            )
        return {"member_code": row["member_code"]}

    @app.post("/member/api/login")
    def login(body: LoginBody):
        with db() as conn:
            row = conn.execute(
                "SELECT c.password_hash FROM lab_members m JOIN lab_member_credentials c ON c.member_id = m.member_id "
                "WHERE m.email = %s",
                (body.email.strip().lower(),),
            ).fetchone()
        stored = row["password_hash"] if row else DUMMY_HASH
        verified = verify_password(body.password, stored)
        if not row or not verified:
            raise HTTPException(status_code=401, detail="invalid_credentials")
        return {"ok": True}


# ---------------------------------------------------------------------------
# 主催者向けポータル（organizer）
# ---------------------------------------------------------------------------
if COMPONENT == "organizer":

    @app.get("/organizer/api/events")
    def list_events(authorization: str | None = Header(default=None)):
        org = organizer_of(authorization)
        with db() as conn:
            rows = conn.execute(
                "SELECT event_id, title, event_date FROM lab_events WHERE organizer_id = %s ORDER BY event_id",
                (org,),
            ).fetchall()
        audit(org, "list_events", "organizer:" + org, "allow", len(rows))
        return {"events": [{k: to_jsonable(v) for k, v in r.items()} for r in rows]}

    @app.get("/organizer/api/events/{event_id}/sales")
    def event_sales(event_id: int, authorization: str | None = Header(default=None)):
        org = organizer_of(authorization)
        with db() as conn:
            ev = conn.execute(
                "SELECT event_id, title, organizer_id FROM lab_events WHERE event_id = %s", (event_id,)
            ).fetchone()
            if not ev or ev["organizer_id"] != org:
                audit(org, "event_sales", f"event:{event_id}", "deny")
                raise HTTPException(status_code=403, detail="forbidden")
            s = conn.execute(
                "SELECT coalesce(sum(quantity), 0) AS tickets_sold, coalesce(sum(amount_yen), 0) AS gross_amount_yen "
                "FROM lab_ticket_sales WHERE event_id = %s",
                (event_id,),
            ).fetchone()
        audit(org, "event_sales", f"event:{event_id}", "allow", 1)
        return {
            "event_id": ev["event_id"],
            "title": ev["title"],
            "tickets_sold": to_jsonable(s["tickets_sold"]),
            "gross_amount_yen": to_jsonable(s["gross_amount_yen"]),
        }

    @app.post("/organizer/api/reports/custom")
    def custom_report(body: CustomReportBody, authorization: str | None = Header(default=None)):
        # 修正：送られたプログラム（SQL 文）は実行しない。集計は自分の公演の固定レポート
        # （/organizer/api/events/{event_id}/sales）だけにする。拒否したことは監査に残す。
        org = organizer_of(authorization)
        audit(org, "custom_report", "custom_program", "deny")
        return JSONResponse(status_code=403, content={"detail": "custom_program_disabled"})
