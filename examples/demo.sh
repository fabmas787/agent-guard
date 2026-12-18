#!/bin/sh
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
POLICY_TEMPLATE="$REPO_ROOT/examples/strict_mcp_filesystem_policies.toml"

if [ ! -f "$POLICY_TEMPLATE" ]; then
  printf 'error: run from repository checkout (missing %s)\n' "$POLICY_TEMPLATE" >&2
  exit 1
fi

if [ -x "$REPO_ROOT/target/release/agent-guard" ]; then
  BIN="$REPO_ROOT/target/release/agent-guard"
elif [ -x "$REPO_ROOT/target/debug/agent-guard" ]; then
  BIN="$REPO_ROOT/target/debug/agent-guard"
else
  (cd "$REPO_ROOT" && cargo build --locked -p agent-guard-proxy)
  BIN="$REPO_ROOT/target/debug/agent-guard"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/ws" "$TMP/ctrl"
chmod 700 "$TMP/ctrl"
DEMO_WS="$(cd "$TMP/ws" && pwd -P)"
CTRL="$TMP/ctrl"
KEY="$CTRL/hmac.key"
POLICY="$CTRL/policies.toml"
AUDIT="$CTRL/audit.jsonl"
CHECKPOINT="$CTRL/audit.checkpoint"
OUT="$TMP/out.jsonl"

printf 'hello from the workspace\n' > "$DEMO_WS/hello.txt"
printf 'original\n' > "$DEMO_WS/protected.txt"
od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$KEY"
printf '\n' >> "$KEY"
chmod 600 "$KEY"

sed "s|\"/workspace\"|\"$DEMO_WS\"|g" "$POLICY_TEMPLATE" > "$POLICY"

printf '%s\n' \
  "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_text_file\",\"arguments\":{\"path\":\"$DEMO_WS/hello.txt\"}}}" \
  "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"write_file\",\"arguments\":{\"path\":\"$DEMO_WS/protected.txt\",\"content\":\"mutated\"}}}" \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rm_rf","arguments":{}}}' \
| "$BIN" proxy \
    --policy "$POLICY" \
    --audit "$AUDIT" \
    --hmac-key-file "$KEY" \
    --checkpoint "$CHECKPOINT" \
    --workspace-root "$DEMO_WS" \
    --allowed-root "$DEMO_WS" \
    -- sh -c 'while IFS= read -r _; do :; done' \
> "$OUT"

grep -q '"id":1' "$OUT" && grep '"id":1' "$OUT" | grep -q 'hello from the workspace' || {
  printf 'error: expected ALLOW response for id=1\n' >&2
  cat "$OUT" >&2
  exit 1
}
grep -q '"id":2' "$OUT" && grep '"id":2' "$OUT" | grep -q -- '-32002' || {
  printf 'error: expected BLOCK (-32002) response for id=2\n' >&2
  cat "$OUT" >&2
  exit 1
}
grep -q '"id":3' "$OUT" && grep '"id":3' "$OUT" | grep -q -- '-32001' || {
  printf 'error: expected DENY (-32001) response for id=3\n' >&2
  cat "$OUT" >&2
  exit 1
}

if [ "$(cat "$DEMO_WS/protected.txt")" != "original" ]; then
  printf 'error: protected.txt was unexpectedly modified\n' >&2
  exit 1
fi

REPLAY_OUT="$("$BIN" replay \
  --policy "$POLICY" \
  --audit "$AUDIT" \
  --hmac-key-file "$KEY" \
  --checkpoint "$CHECKPOINT")"

case "$REPLAY_OUT" in
  *"Replay complete: total=4, matched=4, drifts=0"*) ;;
  *)
    printf 'error: unexpected replay output: %s\n' "$REPLAY_OUT" >&2
    exit 1
    ;;
esac

printf '%s\n' \
  'ALLOW     read_text_file    hello from the workspace' \
  'BLOCK     write_file        no approval channel, file unchanged' \
  'DENY      rm_rf             synthetic tool denied by policy' \
  'REPLAY    3 calls, 4 decisions including the approval outcome' \
  "$REPLAY_OUT"
