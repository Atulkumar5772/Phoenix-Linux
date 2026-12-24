#!/usr/bin/env bash
# Simple end-to-end demo: baseline, live tamper, self-heal, verify, audit report.
set -euo pipefail

BIN="${PHOENIX_BIN:-./bin/phoenix-linux}"
if [ ! -x "$BIN" ]; then
  echo "[FAIL] Binary $BIN not found. Run 'make' first."
  exit 1
fi
BIN_ABS="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

TMP_ROOT="$(mktemp -d /tmp/phoenix_demo.XXXXXX)"
PROTECTED_DIR="$TMP_ROOT/protected"
SUB_DIR="$PROTECTED_DIR/sub"
VAULT_DIR="$TMP_ROOT/vault"
CONF_FILE="$TMP_ROOT/phoenix.conf"
LOG_FILE="$TMP_ROOT/daemon.log"
AUDIT_JSON="$TMP_ROOT/phoenix-audit.json"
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
  echo "[FAIL] File was not restored in time: $file"
  tail -30 "$LOG_FILE" || true
  exit 1
}

mkdir -p "$SUB_DIR"
printf "DB_PASSWORD=ground_truth\n" > "$PROTECTED_DIR/app.conf"
chmod 0640 "$PROTECTED_DIR/app.conf"
printf "API_TOKEN=ground_truth\n" > "$PROTECTED_DIR/sub/secrets.env"
chmod 0600 "$PROTECTED_DIR/sub/secrets.env"

APP_HASH="$(sha256sum "$PROTECTED_DIR/app.conf" | awk '{print $1}')"
SECRET_HASH="$(sha256sum "$PROTECTED_DIR/sub/secrets.env" | awk '{print $1}')"

cat > "$CONF_FILE" <<EOF
[general]
vault_dir = $VAULT_DIR
auto_rollback = true
reconcile_interval = 2

[directories]
$PROTECTED_DIR
EOF

echo "============================================================="
echo "  PHOENIX-LINUX DEMO: Real-Time Self-Healing File Protection"
echo "============================================================="
echo "[1/5] Starting daemon and building signed baseline..."
( cd "$TMP_ROOT" && exec "$BIN_ABS" --config "$CONF_FILE" --audit-json "$AUDIT_JSON" > "$LOG_FILE" 2>&1 ) &
DAEMON_PID=$!
for _ in $(seq 1 60); do
  if grep -q "Event Loop active" "$LOG_FILE" 2>/dev/null; then
    break
  fi
  if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    echo "[FAIL] Daemon exited during startup"
    cat "$LOG_FILE"
    exit 1
  fi
  sleep 0.1
done
if ! grep -q "Event Loop active" "$LOG_FILE" 2>/dev/null; then
  echo "[FAIL] Daemon did not reach Event Loop active state"
  cat "$LOG_FILE"
  exit 1
fi
echo "      Daemon PID $DAEMON_PID | baseline ready."

echo "[2/5] Simulating attacks (content overwrite, chmod, delete, symlink swap)..."
printf "DB_PASSWORD=attacker_owned\n" > "$PROTECTED_DIR/app.conf"
chmod 0777 "$PROTECTED_DIR/app.conf"
wait_restored "$PROTECTED_DIR/app.conf" "$APP_HASH" "640"
echo "      - content + permission tamper healed"

rm -f "$PROTECTED_DIR/sub/secrets.env"
wait_restored "$PROTECTED_DIR/sub/secrets.env" "$SECRET_HASH" "600"
echo "      - deleted file resurrected"

kill -STOP "$DAEMON_PID"
rm -rf "$PROTECTED_DIR/sub"
ln -s /etc "$PROTECTED_DIR/sub"
kill -CONT "$DAEMON_PID"
wait_restored "$PROTECTED_DIR/sub/secrets.env" "$SECRET_HASH" "600"
if [ -L "$PROTECTED_DIR/sub" ]; then
  echo "[FAIL] Symlink-swapped directory was not healed"
  exit 1
fi
echo "      - directory symlink swap healed safely"

echo "[3/5] Running read-only integrity verification..."
if ! "$BIN_ABS" --config "$CONF_FILE" --verify; then
  echo "[FAIL] Verify reported tampering after self-heal"
  exit 1
fi

echo "[4/5] Stopping daemon and collecting audit report..."
stop_daemon
if [ -f "$AUDIT_JSON" ]; then
  if command -v python3 >/dev/null 2>&1; then
    python3 -m json.tool "$AUDIT_JSON"
  else
    cat "$AUDIT_JSON"
  fi
else
  echo "[FAIL] Audit JSON was not written"
  exit 1
fi

echo "[5/5] Done - Phoenix-Linux detected, healed, and verified all tampering."
