#!/usr/bin/env bash
set -euo pipefail

BIN="${PHOENIX_BIN:-./bin/phoenix-linux}"
if [ ! -x "$BIN" ]; then
  echo "[FAIL] Binary $BIN not found. Run 'make' first."
  exit 1
fi
BIN_ABS="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

TMP_ROOT="$(mktemp -d /tmp/phoenix_cli.XXXXXX)"
PROTECTED_DIR="$TMP_ROOT/protected"
VAULT_DIR="$TMP_ROOT/vault"
CONF_FILE="$TMP_ROOT/phoenix.conf"
FRESH_CONF="$TMP_ROOT/fresh.conf"
FRESH_VAULT="$TMP_ROOT/fresh_vault"
LOG_FILE="$TMP_ROOT/daemon.log"
AUDIT_JSON="$TMP_ROOT/custom-audit.json"
DAEMON_PID=""

stop_daemon() {
  if [ -n "${DAEMON_PID:-}" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill -TERM "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  DAEMON_PID=""
}

cleanup() {
  stop_daemon
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

fail() {
  echo "[FAIL] $1"
  exit 1
}

start_daemon() {
  ( cd "$TMP_ROOT" && exec "$BIN_ABS" --config "$CONF_FILE" --audit-json "$AUDIT_JSON" > "$LOG_FILE" 2>&1 ) &
  DAEMON_PID=$!
  for _ in $(seq 1 60); do
    if grep -q "Event Loop active" "$LOG_FILE" 2>/dev/null; then
      return 0
    fi
    if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
      echo "[FAIL] Daemon exited during startup"
      cat "$LOG_FILE"
      exit 1
    fi
    sleep 0.1
  done
  echo "[FAIL] Daemon did not reach Event Loop active state"
  cat "$LOG_FILE"
  exit 1
}

# json_assert <file> <python-expression over dict 'd'>
json_assert() {
  local file="$1"
  local expr="$2"
  python3 - "$file" "$expr" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
env = {"len": len, "any": any, "all": all, "str": str, "int": int,
       "float": float, "bool": bool, "list": list, "set": set, "min": min, "max": max}
ns = {"d": data, "mismatches": data.get("mismatches", [])}
if not eval(sys.argv[2], env, ns):
    print("JSON assertion failed: " + sys.argv[2], file=sys.stderr)
    print(json.dumps(data, indent=2), file=sys.stderr)
    sys.exit(1)
PY
}

wait_restored() {
  local file="$1" expected_hash="$2" expected_perm="$3"
  for _ in $(seq 1 60); do
    if [ -f "$file" ] && [ ! -L "$file" ]; then
      local hash perm
      hash="$(sha256sum "$file" | awk '{print $1}')"
      perm="$(stat -c "%a" "$file")"
      if [ "$hash" = "$expected_hash" ] && [ "$perm" = "$expected_perm" ]; then
        return 0
      fi
    fi
    sleep 0.1
  done
  return 1
}

mkdir -p "$PROTECTED_DIR/sub"
PROTECTED_REAL="$(readlink -f "$PROTECTED_DIR")"
printf "MAIN_SETTING=trusted\n" > "$PROTECTED_DIR/main.conf"
chmod 0640 "$PROTECTED_DIR/main.conf"
printf "NESTED_SETTING=trusted\n" > "$PROTECTED_DIR/sub/nested.conf"
chmod 0600 "$PROTECTED_DIR/sub/nested.conf"
printf "THIRD_SETTING=trusted\n" > "$PROTECTED_DIR/third.conf"
chmod 0644 "$PROTECTED_DIR/third.conf"

MAIN_HASH="$(sha256sum "$PROTECTED_DIR/main.conf" | awk '{print $1}')"

cat > "$CONF_FILE" <<EOF
[general]
vault_dir = $VAULT_DIR
auto_rollback = true
reconcile_interval = 2

[directories]
$PROTECTED_DIR
EOF

cat > "$FRESH_CONF" <<EOF
[general]
vault_dir = $FRESH_VAULT
auto_rollback = true

[directories]
$PROTECTED_DIR
EOF

# C1: Help/version and CLI argument validation
if ! "$BIN" --version | grep -q "2.2.0"; then
  fail "C1: --version missing 2.2.0"
fi
if ! "$BIN" --help | grep -q -- "--status"; then
  fail "C1: --help missing --status"
fi
if "$BIN" --json >/dev/null 2>&1; then
  fail "C1: --json without --status/--verify accepted"
fi
if "$BIN" --status --verify >/dev/null 2>&1; then
  fail "C1: --status and --verify together accepted"
fi
if "$BIN" --unknown-flag >/dev/null 2>&1; then
  fail "C1: unknown CLI flag accepted"
fi
if "$BIN" --config "$TMP_ROOT/no-such-config.conf" --status >/dev/null 2>&1; then
  fail "C1: explicit missing config accepted for --status"
fi
echo "[PASS] Test C1: CLI Help, Version & Argument Validation"

# C2: Read-only modes do not create / mutate a missing vault
STATUS_JSON="$TMP_ROOT/status_fresh.json"
if ! "$BIN" --config "$FRESH_CONF" --status --json > "$STATUS_JSON" 2>"$TMP_ROOT/status_fresh.err"; then
  fail "C2: --status failed on missing vault (stderr: $(cat "$TMP_ROOT/status_fresh.err"))"
fi
json_assert "$STATUS_JSON" 'd["schema"] == "phoenix-linux.status.v1"'
json_assert "$STATUS_JSON" 'd["baseline_status"] == "not_found"'
json_assert "$STATUS_JSON" 'd["hmac_verified"] is False'
json_assert "$STATUS_JSON" 'd["baseline_entries"] == 0'
json_assert "$STATUS_JSON" 'd["daemon_running"] is False'
if [ -e "$FRESH_VAULT" ]; then
  fail "C2: --status created the vault directory (should be read-only)"
fi

VERIFY_FRESH_JSON="$TMP_ROOT/verify_fresh.json"
set +e
"$BIN" --config "$FRESH_CONF" --verify --json > "$VERIFY_FRESH_JSON" 2>"$TMP_ROOT/verify_fresh.err"
FRESH_RC=$?
set -e
if [ "$FRESH_RC" -eq 0 ]; then
  fail "C2: --verify returned success when baseline is missing"
fi
json_assert "$VERIFY_FRESH_JSON" 'd["schema"] == "phoenix-linux.verify.v1"'
json_assert "$VERIFY_FRESH_JSON" 'd["clean"] is False'
json_assert "$VERIFY_FRESH_JSON" 'd["baseline_status"] == "not_found"'
if [ -e "$FRESH_VAULT" ]; then
  fail "C2: --verify created the vault directory (should be read-only)"
fi
echo "[PASS] Test C2: --status/--verify Stay Read-Only When Vault Missing"

# C3: Daemon running -> status reports daemon_running + clean verify
start_daemon

STATUS_RUN_JSON="$TMP_ROOT/status_running.json"
"$BIN" --config "$CONF_FILE" --status --json > "$STATUS_RUN_JSON"
json_assert "$STATUS_RUN_JSON" 'd["baseline_status"] == "ok"'
json_assert "$STATUS_RUN_JSON" 'd["hmac_verified"] is True'
json_assert "$STATUS_RUN_JSON" 'd["hmac_key_present"] is True'
json_assert "$STATUS_RUN_JSON" 'd["baseline_entries"] == 3'
json_assert "$STATUS_RUN_JSON" 'd["daemon_running"] is True'
json_assert "$STATUS_RUN_JSON" 'd["openat2_available"] in (True, False)'
json_assert "$STATUS_RUN_JSON" 'd["monitored_directories"] == ["'"$PROTECTED_REAL"'"]'
if ! "$BIN" --config "$CONF_FILE" --status | grep -qE "Daemon Running +: yes"; then
  fail "C3: human --status did not report running daemon"
fi

VERIFY_CLEAN_JSON="$TMP_ROOT/verify_clean.json"
"$BIN" --config "$CONF_FILE" --verify --json > "$VERIFY_CLEAN_JSON"
json_assert "$VERIFY_CLEAN_JSON" 'd["clean"] is True'
json_assert "$VERIFY_CLEAN_JSON" 'd["entries_checked"] == 3'
json_assert "$VERIFY_CLEAN_JSON" 'd["mismatches"] == []'
json_assert "$VERIFY_CLEAN_JSON" 'd["summary"]["hash_mismatches"] == 0'
if ! "$BIN" --config "$CONF_FILE" --verify | grep -qE "Clean +: YES"; then
  fail "C3: human --verify did not report clean state"
fi
echo "[PASS] Test C3: Status & Verify JSON Report Running Daemon and Clean State"

# C4: Live tamper is healed; daemon shutdown writes custom audit JSON
printf "MAIN_SETTING=evil\n" > "$PROTECTED_DIR/main.conf"
chmod 0777 "$PROTECTED_DIR/main.conf"
if ! wait_restored "$PROTECTED_DIR/main.conf" "$MAIN_HASH" "640"; then
  fail "C4: daemon did not heal live tamper before CLI audit check"
fi

stop_daemon
if [ ! -f "$AUDIT_JSON" ]; then
  fail "C4: custom --audit-json report was not written"
fi
json_assert "$AUDIT_JSON" 'd["schema"] == "phoenix-linux.audit.v1"'
json_assert "$AUDIT_JSON" 'd["auto_rollback"] is True'
json_assert "$AUDIT_JSON" 'd["events"]["total"] >= 1'
json_assert "$AUDIT_JSON" 'd["events"]["content_rollbacks"] >= 1'
json_assert "$AUDIT_JSON" 'd["events"]["failed_rollbacks"] == 0'
json_assert "$AUDIT_JSON" 'd["hash_cache"]["hits"] >= 0'
json_assert "$AUDIT_JSON" 'd["total_attacks_neutralized"] >= 1'
json_assert "$AUDIT_JSON" '0.0 <= d["defense_success_rate"] <= 100.0'
echo "[PASS] Test C4: Custom JSON Audit Report Written with Rollback Telemetry"

# C5: --verify detects content tamper without modifying the file
printf "MAIN_SETTING=offline_evil\n" > "$PROTECTED_DIR/main.conf"
VERIFY_TAMPER_JSON="$TMP_ROOT/verify_content.json"
set +e
"$BIN" --config "$CONF_FILE" --verify --json > "$VERIFY_TAMPER_JSON"
TAMPER_RC=$?
set -e
if [ "$TAMPER_RC" -eq 0 ]; then
  fail "C5: --verify returned success for tampered content"
fi
json_assert "$VERIFY_TAMPER_JSON" 'd["clean"] is False'
json_assert "$VERIFY_TAMPER_JSON" 'd["summary"]["hash_mismatches"] == 1'
json_assert "$VERIFY_TAMPER_JSON" 'any(m["path"] == "'"$PROTECTED_REAL"'/main.conf" and m["hash"] is True for m in mismatches)'
if ! grep -q "offline_evil" "$PROTECTED_DIR/main.conf"; then
  fail "C5: --verify modified the tampered file (must be read-only)"
fi
HUMAN_TAMPER_OUT="$("$BIN" --config "$CONF_FILE" --verify 2>&1 || true)"
if ! grep -qE "Clean +: NO" <<< "$HUMAN_TAMPER_OUT"; then
  fail "C5: human --verify did not report NO"
fi
printf "MAIN_SETTING=trusted\n" > "$PROTECTED_DIR/main.conf"
chmod 0640 "$PROTECTED_DIR/main.conf"
echo "[PASS] Test C5: Verify Detects Content Tamper Without Healing/Modifying"

# C6: --verify detects permission tamper
chmod 0777 "$PROTECTED_DIR/main.conf"
VERIFY_PERM_JSON="$TMP_ROOT/verify_perm.json"
set +e
"$BIN" --config "$CONF_FILE" --verify --json > "$VERIFY_PERM_JSON"
PERM_RC=$?
set -e
if [ "$PERM_RC" -eq 0 ]; then
  fail "C6: --verify returned success for permission tamper"
fi
json_assert "$VERIFY_PERM_JSON" 'd["summary"]["permission_mismatches"] == 1'
json_assert "$VERIFY_PERM_JSON" 'any(m["permission"] is True and m["hash"] is False for m in mismatches)'
chmod 0640 "$PROTECTED_DIR/main.conf"
echo "[PASS] Test C6: Verify Detects Permission Tamper"

# C7: --verify detects hardlink tamper
EXT_LINK="$TMP_ROOT/ext_nested_link"
ln "$PROTECTED_DIR/sub/nested.conf" "$EXT_LINK"
VERIFY_LINK_JSON="$TMP_ROOT/verify_link.json"
set +e
"$BIN" --config "$CONF_FILE" --verify --json > "$VERIFY_LINK_JSON"
LINK_RC=$?
set -e
rm -f "$EXT_LINK"
if [ "$LINK_RC" -eq 0 ]; then
  fail "C7: --verify returned success for hardlink tamper"
fi
json_assert "$VERIFY_LINK_JSON" 'd["summary"]["hardlink_mismatches"] == 1'
json_assert "$VERIFY_LINK_JSON" 'any(m["hardlink"] is True and m["hash"] is False for m in mismatches)'
echo "[PASS] Test C7: Verify Detects External Hardlink Tamper"

# C8: State is clean again after manual restore
VERIFY_OK_JSON="$TMP_ROOT/verify_ok.json"
"$BIN" --config "$CONF_FILE" --verify --json > "$VERIFY_OK_JSON"
json_assert "$VERIFY_OK_JSON" 'd["clean"] is True'
json_assert "$VERIFY_OK_JSON" 'd["entries_checked"] == 3'
json_assert "$VERIFY_OK_JSON" 'all(v == 0 for v in d["summary"].values())'
json_assert "$VERIFY_OK_JSON" 'd["monitored_roots_valid"] is True'
echo "[PASS] Test C8: Clean Verify After Manual Restore"

# C9: Corrupted/tampered baseline DB is reported by --status/--verify
cp -a "$VAULT_DIR" "$TMP_ROOT/vault_tampered"
TAMPERED_CONF="$TMP_ROOT/tampered.conf"
cat > "$TAMPERED_CONF" <<EOF
[general]
vault_dir = $TMP_ROOT/vault_tampered
auto_rollback = true

[directories]
$PROTECTED_DIR
EOF
printf "# tampered-baseline-line\n" >> "$TMP_ROOT/vault_tampered/.baseline.db"

STATUS_BAD_JSON="$TMP_ROOT/status_bad.json"
set +e
"$BIN" --config "$TAMPERED_CONF" --status --json > "$STATUS_BAD_JSON"
BAD_STATUS_RC=$?
set -e
if [ "$BAD_STATUS_RC" -eq 0 ]; then
  fail "C9: --status returned success for corrupted baseline"
fi
json_assert "$STATUS_BAD_JSON" 'd["baseline_status"] == "corrupted"'
json_assert "$STATUS_BAD_JSON" 'd["hmac_verified"] is False'

VERIFY_BAD_JSON="$TMP_ROOT/verify_bad.json"
set +e
"$BIN" --config "$TAMPERED_CONF" --verify --json > "$VERIFY_BAD_JSON"
BAD_VERIFY_RC=$?
set -e
if [ "$BAD_VERIFY_RC" -eq 0 ]; then
  fail "C9: --verify returned success for corrupted baseline"
fi
json_assert "$VERIFY_BAD_JSON" 'd["clean"] is False'
json_assert "$VERIFY_BAD_JSON" 'd["baseline_status"] == "corrupted"'
echo "[PASS] Test C9: Corrupted Baseline DB Fails Closed in CLI Status/Verify"

# C10: Missing HMAC key is reported as corrupted by CLI modes
cp -a "$VAULT_DIR" "$TMP_ROOT/vault_nokey"
NOKEY_CONF="$TMP_ROOT/nokey.conf"
cat > "$NOKEY_CONF" <<EOF
[general]
vault_dir = $TMP_ROOT/vault_nokey
auto_rollback = true

[directories]
$PROTECTED_DIR
EOF
rm -f "$TMP_ROOT/vault_nokey/.baseline.key"

STATUS_NOKEY_JSON="$TMP_ROOT/status_nokey.json"
set +e
"$BIN" --config "$NOKEY_CONF" --status --json > "$STATUS_NOKEY_JSON"
NOKEY_RC=$?
set -e
if [ "$NOKEY_RC" -eq 0 ]; then
  fail "C10: --status returned success with missing HMAC key"
fi
json_assert "$STATUS_NOKEY_JSON" 'd["baseline_status"] == "corrupted"'
json_assert "$STATUS_NOKEY_JSON" 'd["hmac_key_present"] is False'
echo "[PASS] Test C10: Missing HMAC Key Reported as Corrupted by CLI"

echo "[DONE] ALL 10 PHOENIX-LINUX CLI INTEGRITY TESTS PASSED!"
