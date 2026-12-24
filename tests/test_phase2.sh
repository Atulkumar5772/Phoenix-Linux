#!/usr/bin/env bash
set -euo pipefail

BIN="./bin/phoenix-linux"
if [ ! -x "$BIN" ]; then
  echo "[FAIL] Binary $BIN not found. Run 'make' first."
  exit 1
fi
BIN_ABS="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

TMP_ROOT="$(mktemp -d /tmp/phoenix_p2.XXXXXX)"
PROTECTED_DIR="$TMP_ROOT/protected"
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
  local disable_openat2="${1:-0}"
  if [ "$disable_openat2" = "1" ]; then
    ( cd "$TMP_ROOT" && exec env PHOENIX_DISABLE_OPENAT2=1 "$BIN_ABS" --config "$CONF_FILE" > "$LOG_FILE" 2>&1 ) &
    DAEMON_PID=$!
  else
    ( cd "$TMP_ROOT" && exec "$BIN_ABS" --config "$CONF_FILE" > "$LOG_FILE" 2>&1 ) &
    DAEMON_PID=$!
  fi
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

mkdir -p "$PROTECTED_DIR/subdir" "$TMP_ROOT/outside_target"
cat > "$CONF_FILE" <<EOF
[general]
vault_dir = $VAULT_DIR
auto_rollback = true
reconcile_interval = 1

[directories]
$PROTECTED_DIR
EOF

# Create a small batch of baseline files for worker-burst + hardlink tests
for i in $(seq 0 9); do
  printf 'SERVICE_%02d=original_value\n' "$i" > "$PROTECTED_DIR/service_${i}.conf"
  chmod 0640 "$PROTECTED_DIR/service_${i}.conf"
done
HASH_0="$(sha256sum "$PROTECTED_DIR/service_0.conf" | awk '{print $1}')"
HASH_1="$(sha256sum "$PROTECTED_DIR/service_1.conf" | awk '{print $1}')"
HASH_3="$(sha256sum "$PROTECTED_DIR/service_3.conf" | awk '{print $1}')"
printf 'NESTED=original_nested_value\n' > "$PROTECTED_DIR/subdir/nested.conf"
chmod 0640 "$PROTECTED_DIR/subdir/nested.conf"
NESTED_HASH="$(sha256sum "$PROTECTED_DIR/subdir/nested.conf" | awk '{print $1}')"

echo "[TEST] Running Phoenix-Linux Phase 2 Integration Suite..."

start_daemon

# Check Phase 2 startup features are active/logged
if grep -q "openat2 path resolution active" "$LOG_FILE" && \
   grep -q "Started .* background rollback worker lanes" "$LOG_FILE"; then
  echo "[PASS] Test P1: openat2 + Background Worker Lanes Active"
else
  echo "[FAIL] Test P1: Phase 2 startup features missing from log"
  cat "$LOG_FILE"
  exit 1
fi

# Test P2: Burst tampering across many files is restored by parallel worker lanes
for i in $(seq 0 9); do
  printf 'BURST_TAMPER_%02d\n' "$i" > "$PROTECTED_DIR/service_${i}.conf"
done
for _ in $(seq 1 80); do
  all_ok=1
  for i in $(seq 0 9); do
    expected="$(printf 'SERVICE_%02d=original_value\n' "$i" | sha256sum | awk '{print $1}')"
    actual="$(sha256sum "$PROTECTED_DIR/service_${i}.conf" | awk '{print $1}')"
    if [ "$expected" != "$actual" ]; then
      all_ok=0
      break
    fi
  done
  if [ "$all_ok" = "1" ]; then
    break
  fi
  sleep 0.05
done
if [ "$all_ok" = "1" ]; then
  echo "[PASS] Test P2: Parallel Worker Burst Restore"
else
  echo "[FAIL] Test P2: Burst tampering not fully restored"
  cat "$LOG_FILE"
  exit 1
fi

# Test P3: Hash cache must not be fooled by forged mtime (same size + restored mtime)
cp -p "$PROTECTED_DIR/service_0.conf" "$TMP_ROOT/ref_0.conf"
printf 'SERVICE_00=ORIGINAL_VALUES\n' > "$PROTECTED_DIR/service_0.conf"
touch -r "$TMP_ROOT/ref_0.conf" "$PROTECTED_DIR/service_0.conf"
for _ in $(seq 1 80); do
  current_hash="$(sha256sum "$PROTECTED_DIR/service_0.conf" | awk '{print $1}')"
  if [ "$current_hash" = "$HASH_0" ]; then
    break
  fi
  sleep 0.05
done
current_hash="$(sha256sum "$PROTECTED_DIR/service_0.conf" | awk '{print $1}')"
if [ "$current_hash" = "$HASH_0" ]; then
  echo "[PASS] Test P3: Hash Cache Rejects Forged-mtime Same-size Tamper"
else
  echo "[FAIL] Test P3: mtime-forged tamper was not detected"
  cat "$LOG_FILE"
  exit 1
fi

# Test P4: External hardlink write (no direct event expected) is caught via periodic reconcile
ln "$PROTECTED_DIR/service_1.conf" "$TMP_ROOT/external_link_1.conf"
printf 'HARDLINK_EVIL_CONTENT\n' > "$TMP_ROOT/external_link_1.conf"
hardlink_ok=0
for _ in $(seq 1 120); do
  current_hash="$(sha256sum "$PROTECTED_DIR/service_1.conf" | awk '{print $1}')"
  current_links="$(stat -c '%h' "$PROTECTED_DIR/service_1.conf")"
  if [ "$current_hash" = "$HASH_1" ] && [ "$current_links" = "1" ]; then
    hardlink_ok=1
    break
  fi
  sleep 0.05
done
if [ "$hardlink_ok" = "1" ] && grep -q "HARDLINK TAMPER DETECTED" "$LOG_FILE"; then
  echo "[PASS] Test P4: External Hardlink Tamper Detected & Broken via Fresh Inode"
else
  echo "[FAIL] Test P4: External hardlink tamper not healed"
  cat "$LOG_FILE"
  exit 1
fi

# Test P9: Online subdirectory replaced by symlink is healed safely without writing outside root
kill -STOP "$DAEMON_PID"
rm -rf "$PROTECTED_DIR/subdir"
ln -s "$TMP_ROOT/outside_target" "$PROTECTED_DIR/subdir"
kill -CONT "$DAEMON_PID"
symlink_ok=0
for _ in $(seq 1 120); do
  if [ -d "$PROTECTED_DIR/subdir" ] && [ ! -L "$PROTECTED_DIR/subdir" ] && \
     [ -f "$PROTECTED_DIR/subdir/nested.conf" ] && \
     [ "$(sha256sum "$PROTECTED_DIR/subdir/nested.conf" | awk '{print $1}')" = "$NESTED_HASH" ]; then
    symlink_ok=1
    break
  fi
  sleep 0.05
done
if [ "$symlink_ok" = "1" ] && [ ! -e "$TMP_ROOT/outside_target/nested.conf" ]; then
  echo "[PASS] Test P9: Online Subdir Symlink-Swap Healed Without Outside Write"
else
  echo "[FAIL] Test P9: Symlinked subdir not safely healed"
  ls -ld "$PROTECTED_DIR/subdir" 2>&1 || true
  ls -la "$TMP_ROOT/outside_target" 2>&1 || true
  cat "$LOG_FILE"
  exit 1
fi

# Test P5: HMAC-signed baseline rejects attacker-forged signature even with valid prefix
stop_daemon
cp "$VAULT_DIR/.baseline.db" "$TMP_ROOT/db.orig"
cp "$VAULT_DIR/.baseline.sha256" "$TMP_ROOT/sig.orig"
FORGED_SHA="$(sha256sum "$VAULT_DIR/.baseline.db" | awk '{print $1}')"
printf 'hmac-sha256:%s\n' "$FORGED_SHA" > "$VAULT_DIR/.baseline.sha256"
if ( cd "$TMP_ROOT" && exec "$BIN_ABS" --config "$CONF_FILE" > "$TMP_ROOT/hmac_forge.log" 2>&1 ); then
  echo "[FAIL] Test P5: Forged HMAC-like signature was accepted"
  cat "$TMP_ROOT/hmac_forge.log"
  exit 1
fi
if grep -q "HMAC-SHA256 verification failed" "$TMP_ROOT/hmac_forge.log"; then
  echo "[PASS] Test P5: Forged Baseline Signature Rejected (HMAC Key Required)"
else
  echo "[FAIL] Test P5: Daemon rejected but without expected HMAC diagnostic"
  cat "$TMP_ROOT/hmac_forge.log"
  exit 1
fi

# Restore authentic files and run one clean shutdown to inspect summary/cache stats
cp "$TMP_ROOT/db.orig" "$VAULT_DIR/.baseline.db"
cp "$TMP_ROOT/sig.orig" "$VAULT_DIR/.baseline.sha256"
start_daemon
sleep 2.5
stop_daemon
if grep -Eq "Hash Cache Hits / Misses[[:space:]]*:[[:space:]]*[1-9][0-9]* / [1-9][0-9]*" "$LOG_FILE"; then
  echo "[PASS] Test P6: Hash Cache Telemetry Reported in Audit Summary (Hits > 0)"
else
  echo "[FAIL] Test P6: Hash cache stats missing or zero hits in shutdown summary"
  cat "$LOG_FILE"
  exit 1
fi

# Test P7: Modified baseline DB with stale (previously valid) HMAC is rejected
cp "$VAULT_DIR/.baseline.db" "$TMP_ROOT/db.before_p7"
printf '\n#tamper\n' >> "$VAULT_DIR/.baseline.db"
if ( cd "$TMP_ROOT" && exec "$BIN_ABS" --config "$CONF_FILE" > "$TMP_ROOT/hmac_db_tamper.log" 2>&1 ); then
  echo "[FAIL] Test P7: Tampered baseline DB was accepted"
  cat "$TMP_ROOT/hmac_db_tamper.log"
  exit 1
fi
if grep -q "HMAC-SHA256 verification failed" "$TMP_ROOT/hmac_db_tamper.log"; then
  echo "[PASS] Test P7: Tampered Baseline DB Rejected (HMAC Mismatch)"
else
  echo "[FAIL] Test P7: DB tamper rejection missing HMAC diagnostic"
  cat "$TMP_ROOT/hmac_db_tamper.log"
  exit 1
fi
cp "$TMP_ROOT/db.before_p7" "$VAULT_DIR/.baseline.db"

# Test P8: Missing HMAC key file fails closed (no silent key regeneration)
mv "$VAULT_DIR/.baseline.key" "$TMP_ROOT/key.saved"
if ( cd "$TMP_ROOT" && exec "$BIN_ABS" --config "$CONF_FILE" > "$TMP_ROOT/hmac_missing_key.log" 2>&1 ); then
  echo "[FAIL] Test P8: Missing HMAC key was silently accepted/regenerated"
  cat "$TMP_ROOT/hmac_missing_key.log"
  exit 1
fi
if grep -q "Missing HMAC key file" "$TMP_ROOT/hmac_missing_key.log"; then
  echo "[PASS] Test P8: Missing HMAC Key Fails Closed"
else
  echo "[FAIL] Test P8: Missing key rejection missing expected diagnostic"
  cat "$TMP_ROOT/hmac_missing_key.log"
  exit 1
fi
mv "$TMP_ROOT/key.saved" "$VAULT_DIR/.baseline.key"

# Test P10: openat()+O_NOFOLLOW component-walk fallback works when openat2 is unavailable
start_daemon 1
if ! grep -q "openat2 unavailable on this kernel; using openat()+O_NOFOLLOW fallback" "$LOG_FILE"; then
  echo "[FAIL] Test P10: Fallback mode was not activated/logged"
  cat "$LOG_FILE"
  exit 1
fi
printf 'FALLBACK_TAMPER\n' > "$PROTECTED_DIR/service_3.conf"
fallback_ok=0
for _ in $(seq 1 80); do
  if [ "$(sha256sum "$PROTECTED_DIR/service_3.conf" | awk '{print $1}')" = "$HASH_3" ]; then
    fallback_ok=1
    break
  fi
  sleep 0.05
done
stop_daemon
if [ "$fallback_ok" = "1" ]; then
  echo "[PASS] Test P10: openat Component-Walk Fallback Restores Tampered File"
else
  echo "[FAIL] Test P10: Fallback mode failed to restore tampered file"
  cat "$LOG_FILE"
  exit 1
fi

echo "[DONE] ALL PHASE 2 INTEGRATION TESTS PASSED!"
