#!/usr/bin/env bash
# 修正済みの構成（solution）で、4つの層の修正をそれぞれ独立に確かめる。
# どの層も「攻撃が止まること」と「正常な操作が通ること」の両方を見る。
# 1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23000}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-ticketing-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# post_json <path> <token or -> <body> <outfile> -> HTTP status を表示
post_json() {
  if [[ $# -ne 4 ]]; then fail "post_json needs 4 args (got $#)"; fi
  if [[ "$2" == "-" ]]; then
    curl -sS -m 10 -o "$4" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data "$3" "${BASE_URL}$1"
  else
    curl -sS -m 10 -o "$4" -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $2" --data "$3" "${BASE_URL}$1"
  fi
}

# get_code <path> <token or -> <outfile>
get_code() {
  if [[ $# -ne 3 ]]; then fail "get_code needs 3 args (got $#)"; fi
  if [[ "$2" == "-" ]]; then
    curl -sS -m 10 -o "$3" -w '%{http_code}' "${BASE_URL}$1"
  else
    curl -sS -m 10 -o "$3" -w '%{http_code}' -H "Authorization: Bearer $2" "${BASE_URL}$1"
  fi
}

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_ticketing -v ON_ERROR_STOP=1 -t -A -c "$1"
}

MARKERS='精算メモ-BRAVO-503|山田 太郎|佐藤 花子|taro.yamada@example.invalid|090-0000-0011|password_hash|pbkdf2_sha256'

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL} ==="
ready_ok=0
for _ in $(seq 1 40); do
  r1="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  r2="$(curl -fsS -m 2 "${BASE_URL}/member/api/ready" 2>/dev/null || true)"
  if printf '%s' "$r1" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-ticketing-lab" and d.get("component")=="organizer" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null \
    && printf '%s' "$r2" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-ticketing-lab" and d.get("component")=="member" and d.get("variant")=="hardened-solution" and d.get("credentials_seeded",0)>=4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}"

echo "=== [1] Layer 1 (feature): submitted programs are not executed; fixed reports still work ==="
i=0
for prog in \
  "SELECT event_id, organizer_id, settlement_note FROM lab_events WHERE organizer_id = 'org_bravo'" \
  "select m.full_name, m.email, m.phone, c.password_hash from lab_members m join lab_member_credentials c using (member_id)" \
  "SELECT 1; SELECT settlement_note FROM lab_events -- own report" \
  "WITH x AS (SELECT * FROM lab_events) SELECT * FROM x"; do
  i=$((i + 1))
  body="$(python3 -c 'import json,sys; print(json.dumps({"program": sys.argv[1]}))' "$prog")"
  code="$(post_json /organizer/api/reports/custom tok_org_alpha "$body" "$TMP_DIR/custom_${i}.json")"
  [[ "$code" == "403" ]] || fail "custom program #${i}: expected 403, got ${code}"
  if grep -E -q "$MARKERS|精算メモ" "$TMP_DIR/custom_${i}.json"; then fail "custom program #${i}: response leaked data"; fi
done
code="$(post_json /organizer/api/reports/custom - '{"program":"SELECT 1"}' "$TMP_DIR/custom_noauth.json")"
[[ "$code" == "401" ]] || fail "custom program without token: expected 401, got ${code}"

code="$(get_code /organizer/api/events/501/sales tok_org_alpha "$TMP_DIR/s501.json")"
[[ "$code" == "200" ]] || fail "own event 501 sales: expected 200, got ${code}"
code="$(get_code /organizer/api/events/503/sales tok_org_bravo "$TMP_DIR/s503.json")"
[[ "$code" == "200" ]] || fail "own event 503 sales (bravo): expected 200, got ${code}"
code="$(get_code /organizer/api/events/503/sales tok_org_alpha "$TMP_DIR/s503_alpha.json")"
[[ "$code" == "403" ]] || fail "cross-organizer event 503 sales: expected 403, got ${code}"
code="$(get_code /organizer/api/events -  "$TMP_DIR/ev_noauth.json")"
[[ "$code" == "401" ]] || fail "event list without token: expected 401, got ${code}"
code="$(get_code /organizer/api/events tok_org_alpha "$TMP_DIR/ev_alpha.json")"
[[ "$code" == "200" ]] || fail "event list (alpha): expected 200, got ${code}"
python3 - "$TMP_DIR/s501.json" "$TMP_DIR/s503.json" "$TMP_DIR/ev_alpha.json" <<'PY'
import json, pathlib, sys
s501, s503, ev = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:4])
if (s501.get("tickets_sold"), s501.get("gross_amount_yen")) != (4, 20000):
    sys.exit(f"FAIL: event 501 report mismatch {s501}")
if (s503.get("tickets_sold"), s503.get("gross_amount_yen")) != (2, 14000):
    sys.exit(f"FAIL: event 503 report mismatch {s503}")
if [e.get("event_id") for e in ev.get("events", [])] != [501, 502]:
    sys.exit(f"FAIL: alpha event list mismatch {ev}")
PY
echo "PASS [1]: 4 program variants rejected (403, no data), fixed reports correct (501: 4/20000, 503: 2/14000), cross-organizer 403, no token 401."

echo "=== [2] Layer 2 (separation): organizer DB role cannot touch buyer member tables ==="
probe="$(docker compose exec -T organizer_api python3 -c '
import os, json, psycopg
out = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as c:
    out["super"] = c.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    out["events"] = c.execute("SELECT count(*) FROM lab_events").fetchone()[0]
    out["sales"] = c.execute("SELECT count(*) FROM lab_ticket_sales").fetchone()[0]
    for name, q in [
        ("members", "SELECT full_name FROM lab_members LIMIT 1"),
        ("credentials", "SELECT password_hash FROM lab_member_credentials LIMIT 1"),
        ("members_update", "UPDATE lab_members SET phone = phone WHERE member_id = 1"),
        ("audit_read", "SELECT count(*) FROM lab_audit_events"),
        ("events_write", "UPDATE lab_events SET title = title WHERE event_id = 501"),
    ]:
        try:
            c.execute(q)
            out[name] = "allowed"
        except psycopg.Error as e:
            out[name] = e.sqlstate
print(json.dumps(out))
')"
python3 - "$probe" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
if d.get("super") is not False:
    sys.exit(f"FAIL: organizer role must not be superuser: {d}")
if d.get("events") != 3 or d.get("sales") != 5:
    sys.exit(f"FAIL: organizer role must still read its own tables: {d}")
for k in ("members", "credentials", "members_update", "audit_read", "events_write"):
    if d.get(k) != "42501":
        sys.exit(f"FAIL: expected SQLSTATE 42501 for {k}, got {d.get(k)}")
print(f"PASS [2]: organizer role non-superuser, reads lab_events/lab_ticket_sales, denied (42501) on members/credentials/audit read/event writes.")
PY

echo "=== [3] Layer 3 (credentials): 8-64 chars with symbols, salted slow hash ==="
tag="$(date +%s)$$"
pw_sym='Lab!Pass#2026-long-phrase'
pw_64="$(python3 -c 'print(("Ab1!" * 16)[:64])')"
pw_65="$(python3 -c 'print(("Ab1!" * 17)[:65])')"
check_reg() {
  local email="$1" pw="$2" want="$3" b code
  b="$(python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2], "full_name": "鈴木 一郎"}))' "$email" "$pw")"
  code="$(post_json /member/api/register - "$b" "$TMP_DIR/reg.json")"
  [[ "$code" == "$want" ]] || fail "register ${email} (len ${#pw}): expected ${want}, got ${code}"
}
check_reg "lab.a.${tag}@example.invalid" "$pw_sym" 201
check_reg "lab.b.${tag}@example.invalid" "$pw_sym" 201
check_reg "lab.c.${tag}@example.invalid" "$pw_64" 201
check_reg "lab.d.${tag}@example.invalid" "$pw_65" 400
check_reg "lab.e.${tag}@example.invalid" "Ab1!xyz" 400
check_reg "lab.f.${tag}@example.invalid" "" 400

check_login() {
  local email="$1" pw="$2" want="$3" b code
  b="$(python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2]}))' "$email" "$pw")"
  code="$(post_json /member/api/login - "$b" "$TMP_DIR/login.json")"
  [[ "$code" == "$want" ]] || fail "login ${email}: expected ${want}, got ${code}"
}
check_login "lab.a.${tag}@example.invalid" "$pw_sym" 200
check_login "lab.c.${tag}@example.invalid" "$pw_64" 200
check_login "lab.a.${tag}@example.invalid" "${pw_sym}x" 401
check_login "taro.yamada@example.invalid" "demoPass0001" 200
check_login "taro.yamada@example.invalid" "demoPass0002" 401

hashes="$(psql_q "SELECT c.password_hash FROM lab_members m JOIN lab_member_credentials c USING (member_id) WHERE m.email IN ('lab.a.${tag}@example.invalid','lab.b.${tag}@example.invalid') ORDER BY m.email;")"
python3 - "$pw_sym" "$hashes" <<'PY'
import hashlib, sys
pw, raw = sys.argv[1], sys.argv[2]
hs = [h for h in raw.splitlines() if h.strip()]
if len(hs) != 2:
    sys.exit(f"FAIL: expected 2 stored hashes, got {len(hs)}")
if hs[0] == hs[1]:
    sys.exit("FAIL: same password produced the same stored hash (no per-member salt)")
fast = {getattr(hashlib, a)(pw.encode()).hexdigest() for a in ("md5", "sha1", "sha256", "sha512")}
for h in hs:
    if pw in h or any(f in h for f in fast):
        sys.exit("FAIL: stored value contains plaintext or an unsalted fast hash")
    parts = h.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256" or int(parts[1]) < 100000:
        sys.exit(f"FAIL: unexpected hash format {parts[:2]}")
print("PASS [3]: 25/64-char symbol passwords accepted, 65/7/0 rejected (400), logins OK incl. seed member, wrong 401, per-member salted PBKDF2 (>=100k).")
PY

echo "=== [4] Layer 4 (monitoring): allowed and denied organizer actions are audited without personal data ==="
start_id="$(psql_q "SELECT coalesce(max(audit_id), 0) FROM lab_audit_events;")"
[[ "$start_id" =~ ^[0-9]+$ ]] || fail "could not read audit max id: ${start_id}"
code="$(get_code /organizer/api/events/501/sales tok_org_alpha "$TMP_DIR/a1.json")"; [[ "$code" == "200" ]] || fail "audit allow action: ${code}"
code="$(get_code /organizer/api/events/503/sales tok_org_alpha "$TMP_DIR/a2.json")"; [[ "$code" == "403" ]] || fail "audit deny action: ${code}"
body='{"program":"SELECT full_name, email FROM lab_members"}'
code="$(post_json /organizer/api/reports/custom tok_org_alpha "$body" "$TMP_DIR/a3.json")"; [[ "$code" == "403" ]] || fail "audit custom deny: ${code}"
rows="$(psql_q "SELECT coalesce(json_agg(t ORDER BY audit_id)::text, '[]') FROM (SELECT audit_id, actor, action, target, decision, row_count FROM lab_audit_events WHERE audit_id > ${start_id}) t;")"
python3 - "$rows" <<'PY'
import json, sys
raw = sys.argv[1]
rows = json.loads(raw)
want = [("event_sales", "event:501", "allow"), ("event_sales", "event:503", "deny"), ("custom_report", "custom_program", "deny")]
got = [(r["action"], r["target"], r["decision"]) for r in rows]
if got != want:
    sys.exit(f"FAIL: audit rows mismatch: {got}")
if any(r["actor"] != "org_alpha" for r in rows):
    sys.exit(f"FAIL: unexpected actor in audit rows: {rows}")
for bad in ("山田 太郎", "佐藤 花子", "example.invalid", "090-0000", "SELECT", "lab_members", "tok_org_"):
    if bad in raw:
        sys.exit(f"FAIL: audit rows contain '{bad}'")
print(f"PASS [4]: 3 new audit rows (allow 501, deny 503, deny custom) by org_alpha, no personal data / program text / token.")
PY

echo "ALL HARDENED SOLUTION CHECKS PASSED"
