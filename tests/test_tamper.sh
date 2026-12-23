#!/usr/bin/env bash
set -euo pipefail

BIN="./bin/phoenix-linux"
if [ ! -x "$BIN" ]; then
  echo "❌ Binary $BIN not found. Run 'make' first."
  exit 1
fi

TMP_ROOT="$(mktemp -d /tmp/phoenix_test.XXXXXX)"
PROTECTED_DIR="$TMP_ROOT/protected"
VAULT_DIR="$TMP_ROOT/vault"
CONF_FILE="$TMP_ROOT/phoenix.conf"
LOG_FILE="$TMP_ROOT/daemon.log"

cleanup() {
  if [ -n "${DAEMON_PID:-}" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
    kill -TERM "$DAEMON_PID" 2>/dev/null || true
    wait "$DAEMON_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

mkdir -p "$PROTECTED_DIR"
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

"$BIN" --config "$CONF_FILE" > "$LOG_FILE" 2>&1 &
DAEMON_PID=$!

# Wait for event loop startup
for _ in $(seq 1 30); do
  if grep -q "Event Loop active" "$LOG_FILE" 2>/dev/null; then
    break
  fi
  sleep 0.1
done

assert_restored() {
  local test_name="$1"
  local cur_hash cur_perm
  for _ in $(seq 1 30); do
    if [ -f "$TARGET_FILE" ] && [ ! -L "$TARGET_FILE" ]; then
      cur_hash="$(sha256sum "$TARGET_FILE" | awk '{print $1}')"
      cur_perm="$(stat -c "%a" "$TARGET_FILE")"
      if [ "$cur_hash" = "$ORIG_HASH" ] && [ "$cur_perm" = "640" ]; then
        echo "✅ PASS: $test_name"
        return 0
      fi
    fi
    sleep 0.05
  done
  echo "❌ FAIL: $test_name (hash=$cur_hash expected=$ORIG_HASH, perm=$cur_perm expected=640)"
  cat "$LOG_FILE"
  exit 1
}

echo "🧪 Running Phoenix-Linux Tamper & Self-Healing Tests..."

# Test 1: Content Tampering
echo "HACKED_CONTENT" > "$TARGET_FILE"
assert_restored "Test 1: Content Overwrite Rollback"

# Test 2: Permission Tampering (chmod 777)
chmod 0777 "$TARGET_FILE"
assert_restored "Test 2: Permission Tampering (chmod 0777 -> 0640)"

# Test 3: Malicious Deletion (rm)
rm -f "$TARGET_FILE"
assert_restored "Test 3: Malicious Deletion Resurrection"

# Test 4: Move / Rename Bypass (mv)
mv "$TARGET_FILE" "$TMP_ROOT/stolen.conf"
assert_restored "Test 4: Move/Rename Bypass Defense (IN_MOVED_FROM)"

# Test 5: Symlink-Swap Attack
ln -sf /etc/passwd "$TARGET_FILE"
assert_restored "Test 5: Symlink-Swap Defense (lstat)"

echo "🏁 ALL 5 PHOENIX-LINUX SECURITY TESTS PASSED!"
