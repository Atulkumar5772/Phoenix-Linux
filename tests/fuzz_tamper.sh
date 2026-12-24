#!/usr/bin/env bash
set -euo pipefail

BIN="${PHOENIX_BIN:-./bin/phoenix-linux}"
if [ ! -x "$BIN" ]; then
  echo "[FAIL] Binary $BIN not found. Run 'make' first."
  exit 1
fi
BIN_ABS="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

SEED="${PHOENIX_FUZZ_SEED:-20261224}"
ITERS="${PHOENIX_FUZZ_ITERS:-20}"
TMP_ROOT="$(mktemp -d /tmp/phoenix_fuzz.XXXXXX)"
PROTECTED_DIR="$TMP_ROOT/protected"
SUB_DIR="$PROTECTED_DIR/sub"
VAULT_DIR="$TMP_ROOT/vault"
CONF_FILE="$TMP_ROOT/phoenix.conf"
LOG_FILE="$TMP_ROOT/daemon.log"
AUDIT_JSON="$TMP_ROOT/fuzz-audit.json"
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

mkdir -p "$SUB_DIR"
cat > "$CONF_FILE" <<EOF
[general]
vault_dir = $VAULT_DIR
auto_rollback = true
reconcile_interval = 1

[directories]
$PROTECTED_DIR
EOF

FILES=(
  "$PROTECTED_DIR/f0.conf"
  "$PROTECTED_DIR/f1.conf"
  "$PROTECTED_DIR/f2.conf"
  "$SUB_DIR/f3.env"
  "$SUB_DIR/f4.env"
)
PERMS=(640 600 644 640 600)

for idx in "${!FILES[@]}"; do
  printf "FILE_%s=ground_truth_%s\n" "$idx" "$SEED" > "${FILES[$idx]}"
  chmod "${PERMS[$idx]}" "${FILES[$idx]}"
done

declare -a EXPECTED_HASH
declare -a EXPECTED_PERM
for idx in "${!FILES[@]}"; do
  EXPECTED_HASH[idx]="$(sha256sum "${FILES[$idx]}" | awk '{print $1}')"
  EXPECTED_PERM[idx]="${PERMS[$idx]}"
done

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

next_rand() {
  SEED=$(( (SEED * 1103515245 + 12345) & 0x7fffffff ))
}

mkdir -p "$TMP_ROOT/outside_target"
echo "[FUZZ] seed=${SEED} iterations=${ITERS} files=${#FILES[@]}"

for iter in $(seq 1 "$ITERS"); do
  next_rand
  file_idx=$(( SEED % ${#FILES[@]} ))
  target="${FILES[$file_idx]}"
  next_rand
  op=$(( SEED % 7 ))

  case "$op" in
    0)
      # Random content overwrite (never follow a symlink target)
      next_rand
      if [ -f "$target" ] && [ ! -L "$target" ]; then
        printf "FUZZ_OVERWRITE=%s_%s\n" "$iter" "$SEED" > "$target" 2>/dev/null || true
      fi
      ;;
    1)
      # Permission tamper (never chmod through a symlink)
      if [ -f "$target" ] && [ ! -L "$target" ]; then
        chmod 0777 "$target" 2>/dev/null || true
      fi
      ;;
    2)
      # Truncate (never follow a symlink target)
      if [ -f "$target" ] && [ ! -L "$target" ]; then
        : > "$target" 2>/dev/null || true
      fi
      ;;
    3)
      # Delete
      rm -f "$target" 2>/dev/null || true
      ;;
    4)
      # Replace with symlink to an outside file
      rm -f "$target" 2>/dev/null || true
      ln -s /etc/hostname "$target" 2>/dev/null || true
      ;;
    5)
      # Hardlink + write through outside path (detected by periodic reconcile)
      if [ -f "$target" ] && [ ! -L "$target" ]; then
        ext="$TMP_ROOT/ext_link_$iter"
        if ln "$target" "$ext" 2>/dev/null; then
          printf "FUZZ_HARDLINK=%s\n" "$iter" > "$ext" 2>/dev/null || true
        fi
      fi
      ;;
    6)
      # Nested directory symlink swap
      if [ -d "$SUB_DIR" ] && [ ! -L "$SUB_DIR" ]; then
        rm -rf "$TMP_ROOT/held_sub"
        if mv "$SUB_DIR" "$TMP_ROOT/held_sub" 2>/dev/null; then
          ln -s "$TMP_ROOT/outside_target" "$SUB_DIR" 2>/dev/null || true
        fi
      fi
      ;;
  esac

  sleep 0.08
done

# Clean up any hardlink artifacts so only the protected tree is checked.
rm -f "$TMP_ROOT"/ext_link_* 2>/dev/null || true

wait_all_restored() {
  for _ in $(seq 1 150); do
    local ok=1
    for idx in "${!FILES[@]}"; do
      local f="${FILES[$idx]}"
      if [ ! -f "$f" ] || [ -L "$f" ]; then
        ok=0
        break
      fi
      if [ "$(stat -c "%a" "$f" 2>/dev/null || echo "")" != "${EXPECTED_PERM[$idx]}" ]; then
        ok=0
        break
      fi
      if [ "$(sha256sum "$f" 2>/dev/null | awk '{print $1}')" != "${EXPECTED_HASH[$idx]}" ]; then
        ok=0
        break
      fi
    done
    if [ "$ok" = "1" ]; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

if ! wait_all_restored; then
  echo "[FAIL] Fuzz run did not converge back to clean baseline after ${ITERS} random tamper operations."
  echo "--- State ---"
  for idx in "${!FILES[@]}"; do
    f="${FILES[$idx]}"
    if [ -L "$f" ]; then
      echo "$f -> symlink"
    elif [ -f "$f" ]; then
      echo "$f mode=$(stat -c '%a' "$f" 2>/dev/null || echo '?') hash=$(sha256sum "$f" | awk '{print $1}') expected=${EXPECTED_HASH[$idx]}"
    else
      echo "$f MISSING"
    fi
  done
  echo "--- Daemon log tail ---"
  tail -60 "$LOG_FILE" || true
  exit 1
fi

if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
  echo "[FAIL] Daemon crashed during fuzz run"
  tail -80 "$LOG_FILE" || true
  exit 1
fi
stop_daemon

if grep -qiE "Segmentation fault|terminate called|std::bad_alloc|Double free|corrupted size" "$LOG_FILE"; then
  fail "Fuzz run log contains crash signatures"
fi
if [ ! -f "$AUDIT_JSON" ]; then
  fail "Fuzz run did not produce audit JSON"
fi
if ! python3 - "$AUDIT_JSON" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    d = json.load(fh)
assert d["schema"] == "phoenix-linux.audit.v1", "wrong schema"
assert d["events"]["total"] >= 1, "expected events processed"
assert d["events"]["failed_rollbacks"] == 0, "unexpected failed rollback"
PY
then
  fail "Fuzz audit JSON validation failed"
fi

VERIFY_JSON="$TMP_ROOT/verify.json"
"$BIN" --config "$CONF_FILE" --verify --json > "$VERIFY_JSON"
python3 - "$VERIFY_JSON" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    d = json.load(fh)
assert d["clean"] is True, f"verify not clean: {d}"
assert d["entries_checked"] == 5, f"unexpected entries count: {d['entries_checked']}"
PY

echo "[PASS] Fuzz run converged cleanly after ${ITERS} randomized tamper operations."
echo "[DONE] PHOENIX-LINUX FUZZ TAMPER STRESS TEST PASSED!"
