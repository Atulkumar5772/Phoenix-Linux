#!/usr/bin/env bash
set -euo pipefail

BIN="./bin/phoenix-linux"
if [ ! -x "$BIN" ]; then
  echo "[FAIL] Binary $BIN not found. Run 'make' first."
  exit 1
fi
BIN_ABS="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

TMP_ROOT="$(mktemp -d /tmp/phoenix_test.XXXXXX)"
PROTECTED_DIR="$TMP_ROOT/protected"
SUB_DIR="$PROTECTED_DIR/sub"
OUTSIDE_DIR="$TMP_ROOT/outside_import"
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
  ( cd "$TMP_ROOT" && exec "$BIN_ABS" --config "$CONF_FILE" > "$LOG_FILE" 2>&1 ) &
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

mkdir -p "$SUB_DIR" "$OUTSIDE_DIR"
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

echo "[TEST] Running Phoenix-Linux Security & Self-Healing Test Suite (20 Tests)..."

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

# Test 5: Symlink-Swap Attack to External Target (/etc/passwd)
rm -f "$TARGET_FILE"
ln -sf /etc/passwd "$TARGET_FILE"
assert_restored "Test 5: Symlink-Swap Defense (/etc/passwd)" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 6: Symlink-Swap Attack to Another Baseline File (nested.conf)
rm -f "$TARGET_FILE"
ln -sf "$NESTED_FILE" "$TARGET_FILE"
assert_restored "Test 6: Symlink-Swap Defense (another baseline file)" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 7: Subdirectory rm -rf Resurrection
rm -rf "$SUB_DIR"
assert_restored "Test 7: Subdirectory rm -rf Resurrection" "$NESTED_FILE" "$NESTED_HASH" "600"

# Test 8: Untracked New File Creation Alert
echo "<?php system(\$_GET['c']); ?>" > "$PROTECTED_DIR/webshell.php"
sleep 0.2
if grep -q "UNTRACKED FILE DETECTED" "$LOG_FILE"; then
  echo "[PASS] Test 8: Untracked New File Detection Alert"
else
  echo "[FAIL] Test 8: Missing UNTRACKED FILE DETECTED log"
  cat "$LOG_FILE"
  exit 1
fi

# Test 9: Moved-in Directory Recursive Untracked Scan
echo "evil_payload" > "$OUTSIDE_DIR/evil_inside.sh"
mv "$OUTSIDE_DIR" "$PROTECTED_DIR/imported_dir"
sleep 0.2
if grep -q "evil_inside.sh" "$LOG_FILE"; then
  echo "[PASS] Test 9: Moved-in Directory Contents Scanned & Alerted"
else
  echo "[FAIL] Test 9: Moved-in directory contents were not scanned"
  cat "$LOG_FILE"
  exit 1
fi

# Test 10: Persistent Baseline Across Daemon Restart (Offline Tamper Healed)
stop_daemon
echo "TROJANED_WHILE_OFFLINE" > "$TARGET_FILE"
start_daemon
assert_restored "Test 10: Offline Tamper Healed on Restart (Persistent Baseline)" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 11: Offline Untracked File Drop NOT Adopted Into Baseline
stop_daemon
echo "OFFLINE_WEBSHELL" > "$PROTECTED_DIR/offline_drop.sh"
start_daemon
if [ ! -f "$VAULT_DIR/snapshots${PROTECTED_DIR}/offline_drop.sh" ] && grep -q "NOT added to baseline" "$LOG_FILE"; then
  echo "[PASS] Test 11: Offline Drop NOT Adopted Into Baseline"
else
  echo "[FAIL] Test 11: Offline drop was wrongly adopted into baseline"
  cat "$LOG_FILE"
  exit 1
fi

# Test 12: FIFO Special File Does NOT Hang Daemon (O_NONBLOCK + Healed)
stop_daemon
rm -f "$TARGET_FILE"
mkfifo "$TARGET_FILE"
start_daemon
assert_restored "Test 12: FIFO Special File Non-Blocking Recovery" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 13: Corrupted Baseline DB Fails Closed (Non-Zero Exit) & Vault Tamper Refused
BACKUP_FILE="$VAULT_DIR/snapshots${TARGET_FILE}"
chmod 0600 "$BACKUP_FILE"
echo "POISONED_BACKUP" > "$BACKUP_FILE"
echo "TRIGGER_HEAL" > "$TARGET_FILE"
sleep 0.25
if ! grep -q "VAULT TAMPER DETECTED" "$LOG_FILE"; then
  echo "[FAIL] Test 13a: Poisoned vault backup was not detected"
  cat "$LOG_FILE"
  exit 1
fi

# Test 14: Attacker file named *.phoenix_tmp.* is NOT hidden from untracked alert
echo "sneaky" > "$PROTECTED_DIR/evil.phoenix_tmp.file"
sleep 0.2
if grep -q "evil.phoenix_tmp.file" "$LOG_FILE"; then
  echo "[PASS] Test 14: Spoofed .phoenix_tmp. Filename Alerted"
else
  echo "[FAIL] Test 14: Spoofed .phoenix_tmp. filename bypassed alert"
  cat "$LOG_FILE"
  exit 1
fi

# Restore valid snapshot via --rebaseline for clean offline dir-symlink & root-delete tests
stop_daemon
printf "DB_HOST=10.0.0.1\nAPI_MODE=strict\n" > "$TARGET_FILE"
chmod 0640 "$TARGET_FILE"
( cd "$TMP_ROOT" && exec "$BIN_ABS" --config "$CONF_FILE" --rebaseline > "$LOG_FILE" 2>&1 ) &
DAEMON_PID=$!
for _ in $(seq 1 40); do
  if grep -q "Event Loop active" "$LOG_FILE" 2>/dev/null; then break; fi
  sleep 0.1
done

# Test 15: Offline Directory-Symlink Swap Recovery
stop_daemon
rm -rf "$SUB_DIR"
ATTACKER_DIR="$TMP_ROOT/attacker_dir"
mkdir -p "$ATTACKER_DIR"
echo "EVIL_NESTED" > "$ATTACKER_DIR/nested.conf"
ln -s "$ATTACKER_DIR" "$SUB_DIR"
start_daemon
assert_restored "Test 15: Offline Directory-Symlink Swap Recovery" "$NESTED_FILE" "$NESTED_HASH" "600"

# Test 16: Offline Monitored Root Deletion Recovery
stop_daemon
rm -rf "$PROTECTED_DIR"
start_daemon
assert_restored "Test 16: Offline Monitored Root Deletion Recovery" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 17: Offline Monitored Root Symlink Swap Recovery
stop_daemon
mv "$PROTECTED_DIR" "$TMP_ROOT/original_root_moved"
ATTACKER_ROOT="$TMP_ROOT/attacker_root"
mkdir -p "$ATTACKER_ROOT/sub"
echo "FAKE_ROOT" > "$ATTACKER_ROOT/secret.conf"
echo "FAKE_NESTED" > "$ATTACKER_ROOT/sub/nested.conf"
ln -s "$ATTACKER_ROOT" "$PROTECTED_DIR"
start_daemon
assert_restored "Test 17: Offline Monitored Root Symlink Swap Recovery" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 18: Offline Monitored Root Replaced by Regular File Recovery
stop_daemon
rm -rf "$PROTECTED_DIR"
printf "NOT_A_DIRECTORY\n" > "$PROTECTED_DIR"
start_daemon
assert_restored "Test 18: Offline Monitored Root Non-Directory Replacement Recovery" "$TARGET_FILE" "$ORIG_HASH" "640"

# Test 19: Internal staging temp files must not raise false untracked alerts
if grep -Eq 'UNTRACKED FILE DETECTED.*\.phoenix_tmp\.[0-9a-f]{16}' "$LOG_FILE"; then
  echo "[FAIL] Test 19: Internal staging temp files raised false untracked alerts"
  cat "$LOG_FILE"
  exit 1
else
  echo "[PASS] Test 19: No False Untracked Alerts From Internal Staging Files"
fi

# Test 20: Offline Nested Directory Replaced by Regular File Recovery
stop_daemon
rm -rf "$SUB_DIR"
printf "NOT_A_DIRECTORY\n" > "$SUB_DIR"
start_daemon
assert_restored "Test 20: Offline Nested Directory Non-Directory Replacement Recovery" "$NESTED_FILE" "$NESTED_HASH" "600"

# Test 13b: Corrupted Baseline DB Fails Closed (Non-Zero Exit)
stop_daemon
echo "CORRUPTED_DB" >> "$VAULT_DIR/.baseline.db"
if ( cd "$TMP_ROOT" && exec "$BIN_ABS" --config "$CONF_FILE" > "$LOG_FILE" 2>&1 ); then
  echo "[FAIL] Test 13b: Corrupted baseline DB should fail-closed (non-zero exit)"
  cat "$LOG_FILE"
  exit 1
else
  echo "[PASS] Test 13: Poisoned Vault Refused & Corrupted Baseline DB Fails Closed"
fi

echo "[DONE] ALL 20 PHOENIX-LINUX SECURITY TESTS PASSED!"
