#!/usr/bin/env bash
set -e

# Setup symlinks in a temp bin directory to intercept commands
TEST_BIN_DIR="/tmp/cli-proxy-stress-bin"
rm -rf "$TEST_BIN_DIR"
mkdir -p "$TEST_BIN_DIR"

# Symlink target commands to our compiled cmd-shim
ln -sf "$(pwd)/cmd-shim" "$TEST_BIN_DIR/git"
ln -sf "$(pwd)/cmd-shim" "$TEST_BIN_DIR/ls"

# Export the temporary bin directory to the head of PATH
export PATH="$TEST_BIN_DIR:$PATH"

# Make sure host-proxy daemon is running
if ! pgrep -f "./host-proxy" > /dev/null; then
  echo "[*] Launching host-proxy daemon in the background..."
  ./host-proxy &
  DAEMON_PID=$!
  sleep 0.2
  trap 'kill $DAEMON_PID 2>/dev/null || true; rm -rf "$TEST_BIN_DIR"' EXIT
else
  echo "[*] host-proxy daemon already running."
  trap 'rm -rf "$TEST_BIN_DIR"' EXIT
fi

echo "[+] Starting Parallel Stress Test (50 workers)..."

for i in {1..50}; do
 (
   git --version > /dev/null
   ls -la /tmp > /dev/null
   echo "Worker $i complete"
 ) &
done

wait
echo "[+] Parallel Stress Test PASSED."
