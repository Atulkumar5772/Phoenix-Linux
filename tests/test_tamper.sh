#!/usr/bin/env bash
set -euo pipefail

BIN="./bin/phoenix-linux"
if [ ! -x "$BIN" ]; then
  echo "[FAIL] Binary $BIN not found. Run 'make' first."
  exit 1
fi

TMP_ROOT="$(mktemp -d /tmp/phoenix_test.XXXXXX)"
PROTECTED_DIR="$TMP_ROOT/protected"
SUB_DIR="$PROTECTED_DIR/sub"
VAULT_DIR="$TMP_ROOT/vault"
CONF_FILE="$TMP_ROOT/phoenix.conf"
LOG_FILE="$TMP_ROOT/daemon.log"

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

start_daemon() {
  "$BIN" --config "$CONF_FILE" > "$LOG_FILE" 2>&1 &
  DAEMON_PID=$!
  for _ in $(seq 1 40); do
    if grep -q "Event Loop active" "$LOG_FILE" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "[FAIL] Daemon did not reach Event Loop active state"
  cat "$LOG_FILE"
  exit 1
}

mkdir -p "$SUB_DIR"
cat > "$CONF_FILE" <<EOF
[general]
vault_dir = $VAULT_DIR
auto_rollback = true

[directories]
$PROTECTED_DIR
EOF

TARGET_FILE="$PROTECTED_DIR/secret.conf"
printf "DB_HOST=10.0.0.1\nAPI_MODE=strict\n" > "$TARGET_FILE"
chmod 0640 "$TARGET_FILE"
ORIG_HASH="$(sha256sum "$TARGET_FILE" | awk '{print $1}')"

NESTED_FILE="$SUB_DIR/nested.conf"
printf "NESTED_KEY=alpha_99\n" > "$NESTED_FILE"
chmod 0600 "$NESTED_FILE"
NESTED_HASH="$(sha256sum "$NESTED_FILE" | awk '{print $1}')"

start_daemon

assert_restored() {
  local test_name="$1"
  local file_path="$2"
  local expected_hash="$3"
  local expected_perm="$4"
  local cur_hash="" cur_perm=""
  for _ in $(seq 1 40); do
    if [ -f "$file_path" ] && [ ! -L "$file_path" ]; then
      cur_hash="$(sha256sum "$file_path" | awk '{print $1}')"
      cur_perm="$(stat -c "%a" "$file_path")"
      if [ "$cur_hash" = "$expected_hash" ] && [ "$cur_perm" = "$expected_perm" ]; then
        echo "[PASS] $test_name"
        return 0
      fi
    fi
    sleep 0.05
  done
  echo "[FAIL] $test_name (hash=$cur_hash expected=$expected_hash, perm=$cur_perm expected=$expected_perm)"
  cat "$LOG_FILE"
  exit 1
}

echo "[TEST] Running Phoenix-Linux Security & Self-Healing Test Suite..."

# Test 1: Content Tampering
echo "HACKED_CONTENT" > "$TARGET_FILE"
assert_restored "Test 1: Content Overwrite Rollback" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 2: Immediate Permission Tampering (chmod 777 right after Test 1 restore)
chmod 0777 "$TARGET_FILE"
assert_restored "Test 2: Immediate Permission Tampering (chmod 0777 -> 0640)" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 3: Malicious Deletion (rm)
rm -f "$TARGET_FILE"
assert_restored "Test 3: Malicious Deletion Resurrection" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 4: Move / Rename Bypass (mv)
mv "$TARGET_FILE" "$TMP_ROOT/stolen.conf"
assert_restored "Test 4: Move/Rename Bypass Defense (IN_MOVED_FROM)" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 5: Symlink-Swap Attack
ln -sf /etc/passwd "$TARGET_FILE"
assert_restored "Test 5: Symlink-Swap Defense (O_NOFOLLOW)" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 6: Subdirectory rm -rf Resurrection
rm -rf "$SUB_DIR"
assert_restored "Test 6: Subdirectory rm -rf Resurrection" "$NESTED_FILE" "$NESTED_HASH" "600"

# Test 7: Untracked File Creation Alert
echo "<?php system(\$_GET['c']); ?>" > "$PROTECTED_DIR/webshell.php"
sleep 0.2
if grep -q "UNTRACKED FILE DETECTED" "$LOG_FILE"; then
  echo "[PASS] Test 7: Untracked New File Detection Alert"
else
  echo "[FAIL] Test 7: Missing UNTRACKED FILE DETECTED log"
  cat "$LOG_FILE"
  exit 1
fi

# Test 8: Persistent Baseline Across Daemon Restart (Tamper While Stopped)
stop_daemon
echo "TROJANED_WHILE_OFFLINE" > "$TARGET_FILE"
start_daemon
assert_restored "Test 8: Offline Tamper Healed on Restart (Persistent Baseline)" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 9: Vault Backup Tampering Refused
BACKUP_FILE="$VAULT_DIR/snapshots${TARGET_FILE}"
chmod 0600 "$BACKUP_FILE"
echo "POISONED_BACKUP" > "$BACKUP_FILE"
echo "TRIGGER_HEAL" > "$TARGET_FILE"
sleep 0.3
if grep -q "VAULT TAMPER DETECTED" "$LOG_FILE"; then
  echo "[PASS] Test 9: Poisoned Vault Backup Rejected (VAULT TAMPER DETECTED)"
else
  echo "[FAIL] Test 9: Poisoned vault backup was not detected"
  cat "$LOG_FILE"
  exit 1
fi

echo "[DONE] ALL 9 PHOENIX-LINUX SECURITY TESTS PASSED!"
