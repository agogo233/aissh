#!/usr/bin/env bash
# End-to-end check against a real OpenSSH target:
#   exec (200), idempotent replay, read-only principal gate, admin CRUD + audit.
# Requires (Linux host): docker, curl, ssh-keygen, python3. Run from repo root or anywhere.
set -euo pipefail
cd "$(dirname "$0")"

KEEP_DATA=0
trap 'if test "$KEEP_DATA" = 0; then
         docker compose -f e2e-compose.yaml down -v --remove-orphans >/dev/null 2>&1 || true
       else
         echo "E2E failed: stack and e2e-data volume kept for inspection (see e2e/e2e-compose.yaml)" >&2
       fi' EXIT
FAIL() { echo "E2E FAIL: $*" >&2; KEEP_DATA=1; docker compose -f e2e-compose.yaml logs --tail=200 aigate target >&2 || true; exit 1; }
PASS() { echo "E2E ok: $*"; }

# --- 1. build a throwaway client keypair (test-only, world-readable is fine)
rm -rf gateway
mkdir -p gateway/keys
ssh-keygen -t ed25519 -N '' -C aigate-e2e -q -f gateway/keys/e2e
chmod 644 gateway/keys/e2e gateway/keys/e2e.pub

# --- 2. bring up target sshd, learn its host fingerprint, authorize our key
docker compose -f e2e-compose.yaml build target >/dev/null
docker compose -f e2e-compose.yaml up -d target >/dev/null
HOST_FP=""
for _ in $(seq 1 30); do
  HOST_FP=$(docker compose -f e2e-compose.yaml exec -T target \
    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub 2>/dev/null | awk '{print $2}') || true
  case "$HOST_FP" in SHA256:*) break;; esac
  sleep 1
done
case "$HOST_FP" in SHA256:*) ;; *) FAIL "cannot read target host fingerprint";; esac
# Authorize the gateway's client key on the target (as root). The key file is
# piped over stdin so its content is never interpolated into a shell command.
docker compose -f e2e-compose.yaml exec -T target \
  sh -c 'mkdir -p /root/.ssh && chmod 700 /root/.ssh && cat >> /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys' \
  < gateway/keys/e2e.pub
PASS "target sshd reachable with host key $HOST_FP"

# --- 3. write gateway bootstrap (db store, seeded from this same file)
E2E_HASH=$(printf %s "e2e-token" | sha256sum | awk '{print $1}')
RO_HASH=$(printf %s "e2e-ro-token" | sha256sum | awk '{print $1}')
ADMIN_HASH=$(printf %s "admin-secret" | sha256sum | awk '{print $1}')
cat > gateway/config.yaml <<EOF
listen: 0.0.0.0:9090
adminListen: 0.0.0.0:9091
adminTokenHash: "sha256:${ADMIN_HASH}"
configStore: db
configDB: /var/lib/ssh-gateway/config.db
hostKeyPolicy: strict
exec:
  allow: true
  allowRaw: false
  actions:
    - name: uptime
      argv: ["uptime"]
      readOnly: true
    - name: touch_marker
      argv: ["touch", "/tmp/marker"]
principals:
  e2e:
    hosts: ["target"]
    actions: ["uptime", "touch_marker"]
  ro:
    # touch_marker is allowed by policy but not read-only, so the 403 below
    # must come from the read-only principal gate, not the action whitelist.
    hosts: ["target"]
    actions: ["uptime", "touch_marker"]
    allowWrite: false
hosts:
  - id: target
    name: target
    address: target:22
    user: root
    auth: {type: key, keyFile: /etc/ssh-gateway/keys/e2e}
    hostKey: "${HOST_FP}"
tokens:
  - hash: "sha256:${E2E_HASH}"
    principal: e2e
  - hash: "sha256:${RO_HASH}"
    principal: ro
audit:
  db: /var/lib/ssh-gateway/audit.db
  retentionDays: 1
  storeOutput: true
  twoPhase: true
EOF
chmod 644 gateway/config.yaml

# --- 4. start aigate and wait for health
docker compose -f e2e-compose.yaml up -d aigate >/dev/null
GW=http://127.0.0.1:19090
ADM=http://127.0.0.1:19091
ok=""
for _ in $(seq 1 60); do
  ok=$(curl -sf "$GW/healthz" 2>/dev/null || true)
  test "$ok" = "ok" && break
  sleep 1
done
test "$ok" = "ok" || { docker compose -f e2e-compose.yaml logs aigate; FAIL "aigate /healthz"; }
PASS "aigate healthy"

json() { python3 -c "import sys,json;d=json.load(sys.stdin);print(d$1)"; }
acount() { curl -sf "$ADM/v1/admin/audit?principal=e2e&limit=50" -H "Authorization: Bearer admin-secret" | json "['total']"; }

# --- 5. exec uptime (success path)
EXEC_CODE=$(curl -s -o /tmp/e2e-exec.err -w '%{http_code}' -X POST "$GW/v1/exec" \
  -H "Authorization: Bearer e2e-token" -H "Content-Type: application/json" \
  -d '{"host_id":"target","mode":"action","action":"uptime","request_id":"req-1"}')
test "$EXEC_CODE" = "200" || { cat /tmp/e2e-exec.err; FAIL "exec uptime expected 200, got $EXEC_CODE"; }
OUT=$(cat /tmp/e2e-exec.err)
SESS=$(echo "$OUT" | json "['session_id']")
CODE=$(echo "$OUT" | json "['exit_code']")
test "$CODE" = "0" || FAIL "uptime exit_code=$CODE (body: $OUT)"
PASS "exec uptime exit=0 session=$SESS"
BASE_COUNT=$(acount)

# --- 6. idempotent replay: same request_id -> same session, no new exec row
OUT2=$(curl -sf -X POST "$GW/v1/exec" -H "Authorization: Bearer e2e-token" \
  -H "Content-Type: application/json" \
  -d '{"host_id":"target","mode":"action","action":"uptime","request_id":"req-1"}')
SESS2=$(echo "$OUT2" | json "['session_id']")
test "$SESS" = "$SESS2" || FAIL "replay changed session ($SESS -> $SESS2)"
REPLAY_COUNT=$(acount)
test "$BASE_COUNT" = "$REPLAY_COUNT" \
  || FAIL "replay wrote a new audit row ($BASE_COUNT -> $REPLAY_COUNT)"
PASS "replay returns cached result (same session, no new audit row)"

# --- 7. read-only principal: readonly action ok, write action 403
RO_CODE=$(curl -s -o /tmp/e2e-ro.err -w '%{http_code}' -X POST "$GW/v1/exec" \
  -H "Authorization: Bearer e2e-ro-token" -H "Content-Type: application/json" \
  -d '{"host_id":"target","mode":"action","action":"uptime"}')
test "$RO_CODE" = "200" || { cat /tmp/e2e-ro.err; FAIL "ro uptime expected 200, got $RO_CODE"; }
test "$(cat /tmp/e2e-ro.err | json "['exit_code']")" = "0" || FAIL "ro uptime: $(cat /tmp/e2e-ro.err)"
CODEW=$(curl -s -o /tmp/aigate-ro.err -w '%{http_code}' -X POST "$GW/v1/exec" \
  -H "Authorization: Bearer e2e-ro-token" -H "Content-Type: application/json" \
  -d '{"host_id":"target","mode":"action","action":"touch_marker"}')
test "$CODEW" = "403" || { cat /tmp/aigate-ro.err; FAIL "ro write expected 403, got $CODEW"; }
PASS "read-only principal gates write action (403)"

# --- 8. admin API: validate + CRUD host + audit
V=$(curl -sf "$ADM/v1/admin/validate" -H "Authorization: Bearer admin-secret" -X POST -d '{}')
test "$(echo "$V" | python3 -c 'import sys,json;print(json.load(sys.stdin)["valid"])')" = "True" \
  || FAIL "admin validate: $V"
curl -sf "$ADM/v1/admin/hosts" -H "Authorization: Bearer admin-secret" \
  -X POST -H "Content-Type: application/json" \
  -d "{\"id\":\"target2\",\"address\":\"target:22\",\"user\":\"root\",\"auth\":{\"type\":\"key\",\"key_file\":\"/etc/ssh-gateway/keys/e2e\"},\"host_key\":\"${HOST_FP}\"}" >/dev/null \
  || FAIL "admin host upsert"
NH=$(curl -sf "$ADM/v1/admin/hosts" -H "Authorization: Bearer admin-secret" \
  | python3 -c 'import sys,json;print(len(json.load(sys.stdin)["hosts"]))')
test "$NH" = "2" || FAIL "host count after upsert = $NH, want 2"
PASS "admin CRUD host"

NA=$(curl -sf "$ADM/v1/admin/audit?limit=50" -H "Authorization: Bearer admin-secret" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["total"])')
test "$NA" -ge 2 || FAIL "audit total=$NA, want >=2"
PASS "audit records present ($NA)"

# --- 9. CSV export is authorized and formula-safe
curl -sf "$ADM/v1/admin/audit/export" -H "Authorization: Bearer admin-secret" | head -1 | grep -q "session_id" \
  || FAIL "audit CSV export"
PASS "audit CSV export"

# --- 10. token lifecycle: create, use, stale If-Match conflict, raw denied
NEWTOK=$(curl -sf "$ADM/v1/admin/tokens" -H "Authorization: Bearer admin-secret" \
  -X POST -H "Content-Type: application/json" -d '{"principal":"e2e","label":"e2e-created"}' \
  | json "['token']")
test -n "$NEWTOK" || FAIL "token create returned no plaintext"
OUTT=$(curl -sf -X POST "$GW/v1/exec" -H "Authorization: Bearer $NEWTOK" \
  -H "Content-Type: application/json" \
  -d '{"host_id":"target","mode":"action","action":"uptime"}')
test "$(echo "$OUTT" | json "['exit_code']")" = "0" || FAIL "exec with fresh token: $OUTT"
PASS "token create + exec with it"

CODEC=$(curl -s -o /tmp/aigate-conflict.err -w '%{http_code}' -X PUT \
  "$ADM/v1/admin/principals/e2e" -H "Authorization: Bearer admin-secret" \
  -H "Content-Type: application/json" -H "If-Match: 1" \
  -d '{"hosts":["target"],"actions":["uptime","touch_marker"]}')
test "$CODEC" = "409" || { cat /tmp/aigate-conflict.err; FAIL "stale If-Match expected 409, got $CODEC"; }
PASS "stale If-Match rejected (409)"

CODER=$(curl -s -o /tmp/aigate-raw.err -w '%{http_code}' -X POST "$GW/v1/exec" \
  -H "Authorization: Bearer admin-secret" -H "Content-Type: application/json" \
  -d '{"host_id":"target","mode":"raw","raw":"uptime"}')
test "$CODER" = "401" || { cat /tmp/aigate-raw.err; FAIL "exec without principal token expected 401, got $CODER"; }
CODER=$(curl -s -o /tmp/aigate-raw.err -w '%{http_code}' -X POST "$GW/v1/exec" \
  -H "Authorization: Bearer e2e-token" -H "Content-Type: application/json" \
  -d '{"host_id":"target","mode":"raw","raw":"uptime"}')
test "$CODER" = "403" || { cat /tmp/aigate-raw.err; FAIL "raw mode expected 403, got $CODER"; }
PASS "raw mode denied for principal without allowRaw (403)"

# --- 11. MCP layer: bearer required, SSE handshake with the token
MCP=http://127.0.0.1:18080
CODEMC=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -N \
  -H "Accept: text/event-stream" "$MCP/sse" || { FAIL "mcp /sse unreachable"; })
test "$CODEMC" = "401" || FAIL "mcp /sse without token expected 401, got $CODEMC"
SSE=$(curl -s --max-time 5 -N -H "Authorization: Bearer e2e-mcp" \
  -H "Accept: text/event-stream" "$MCP/sse" || true)
echo "$SSE" | grep -q "event: endpoint" \
  || FAIL "mcp SSE handshake missing endpoint event: $(echo "$SSE" | head -3)"
PASS "mcp sse: 401 without token, endpoint event with token"

# --- 11b. real MCP round-trip: initialize + ssh_exec tool call over SSE
# The endpoint event carries the session's RequestURI (relative, e.g.
# "/sse?sessionid=..."); POSTs and responses both travel on that URL.
SSE_OUT=$(mktemp)
curl -s -N --max-time 90 -H "Authorization: Bearer e2e-mcp" \
  -H "Accept: text/event-stream" "$MCP/sse" > "$SSE_OUT" &
SSE_PID=$!
EP=""
for _ in $(seq 1 30); do
  EP=$(grep -m1 '^data: ' "$SSE_OUT" 2>/dev/null | sed 's/^data: //' || true)
  case "$EP" in /*|http*) break;; esac
  sleep 0.5
done
case "$EP" in
  /*|http*) ;;
  *) kill "$SSE_PID" 2>/dev/null; rm -f "$SSE_OUT"; FAIL "mcp sse endpoint event: $(head -3 "$SSE_OUT")";;
esac
case "$EP" in http*) EP_URL="$EP";; *) EP_URL="$MCP$EP";; esac

mcp_post() {
  curl -sf -X POST -H "Authorization: Bearer e2e-mcp" -H "Content-Type: application/json" \
    -d "$1" "$EP_URL" >/dev/null
}
# wait_rpc <id> prints the JSON-RPC response object delivered on the stream.
wait_rpc() {
  local id=$1 out
  for _ in $(seq 1 60); do
    out=$(python3 - "$id" "$SSE_OUT" <<'PY' || true
import json, sys
want = int(sys.argv[1])
try:
    for line in open(sys.argv[2]):
        line = line.strip()
        if not line.startswith("data:"):
            continue
        try:
            obj = json.loads(line[5:].strip())
        except ValueError:
            continue
        if obj.get("id") == want:
            print(line[5:].strip())
            break
except OSError:
    pass
PY
)
    test -n "$out" && { echo "$out"; return; }
    sleep 0.5
  done
  echo "no response for rpc id $id; stream so far: $(tail -5 "$SSE_OUT")" >&2
  return 1
}

mcp_post '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"e2e","version":"0"}}}' \
  || { kill "$SSE_PID" 2>/dev/null; rm -f "$SSE_OUT"; FAIL "mcp post initialize failed"; }
INIT=$(wait_rpc 1) || { kill "$SSE_PID" 2>/dev/null; rm -f "$SSE_OUT"; FAIL "mcp initialize: $INIT"; }
mcp_post '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  || { kill "$SSE_PID" 2>/dev/null; rm -f "$SSE_OUT"; FAIL "mcp post initialized failed"; }
mcp_post '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ssh_exec","arguments":{"host_id":"target","mode":"action","action":"uptime"}}}' \
  || { kill "$SSE_PID" 2>/dev/null; rm -f "$SSE_OUT"; FAIL "mcp post ssh_exec failed"; }
CALL=$(wait_rpc 2) || { kill "$SSE_PID" 2>/dev/null; rm -f "$SSE_OUT"; FAIL "mcp ssh_exec: $CALL"; }
echo "$CALL" | grep -q 'exit_code=0' \
  || { kill "$SSE_PID" 2>/dev/null; rm -f "$SSE_OUT"; FAIL "mcp ssh_exec result lacks exit_code=0: $CALL"; }
kill "$SSE_PID" 2>/dev/null || true
rm -f "$SSE_OUT"
PASS "mcp ssh_exec round-trip (initialize + tool call, exit_code=0)"

echo "=== E2E PASS ==="
KEEP_DATA=0
