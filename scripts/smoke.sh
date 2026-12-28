#!/usr/bin/env bash
set -euo pipefail

BIN="$(mktemp -d)/mcpleash"
trap 'rm -rf "$(dirname "$BIN")"' EXIT

go build -o "$BIN" ./cmd/mcpleash

echo "=== 1. Version ==="
"$BIN" version

echo "=== 2. Offline Demo ==="
"$BIN" demo

echo "=== 3. Live Process Wrap (_mock-mcp) ==="
AUDIT="$(dirname "$BIN")/audit.jsonl"
OUT="$(dirname "$BIN")/wrap.out"
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"delete_user","arguments":{"id":"1"}}}' \
  | "$BIN" wrap --read-only --audit-log "$AUDIT" -- "$BIN" _mock-mcp > "$OUT"

grep -q '"code":-32001' "$OUT"
! grep -q '"delete_user"' "$OUT"
grep -q '"verdict":"DENY"' "$AUDIT"
echo "MCPLEASH_SMOKE_PASS"
