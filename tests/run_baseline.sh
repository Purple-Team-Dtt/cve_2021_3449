#!/usr/bin/env bash
# Characterization/golden test driver for the CVE-2021-3449 PoC.
# Language-neutral: runs one implementation's binary against a fixed set
# of local servers and inputs, normalizes volatile output, and either
# records goldens (--record) or compares against them (default).
#
# Usage: run_baseline.sh <binary> [--record] [--out-dir DIR] [--keep-servers]
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FIX="$HERE/fixtures"
GOLD="$HERE/golden"
RECORD=0
OUTDIR="$HERE/results"
KEEP=0
BIN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --record) RECORD=1 ;;
    --out-dir) OUTDIR="$2"; shift ;;
    --keep-servers) KEEP=1 ;;
    *) BIN="$1" ;;
  esac
  shift
done
[ -z "$BIN" ] && { echo "usage: $0 <binary> [--record]" >&2; exit 2; }
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

mkdir -p "$OUTDIR" "$FIX" "$GOLD"

# --- fixtures (generated once, reused so both implementations see the same cert) ---
if [ ! -f "$FIX/cert.pem" ]; then
  openssl req -x509 -newkey rsa:2048 -keyout "$FIX/key.pem" -out "$FIX/cert.pem" \
    -days 3650 -nodes -subj "/CN=localhost" >/dev/null 2>&1
fi
export SCRIPTED_CERT="$FIX/cert.pem"
export SCRIPTED_KEY="$FIX/key.pem"
# the scripted server reads /tmp/cert.pem by default
cp "$FIX/cert.pem" /tmp/cert.pem
cp "$FIX/key.pem" /tmp/key.pem

PORT_BASE="${PORT_BASE:-4500}"
normalize() {
  # ephemeral ports, PIDs, binary paths in usage text are volatile.
  # Approved deviation: the reference DNS error embeds the machine's
  # resolver IP; normalize it on both sides so the texts agree.
  sed -E \
    -e 's/127\.0\.0\.1:[0-9]+->/127.0.0.1:PORT->/g' \
    -e 's/->127\.0\.0\.1:[0-9]+/->127.0.0.1:PORT/g' \
    -e "s#Usage of .*:#Usage of BINARY:#" \
    -e 's/lookup ([^ ]+) on [0-9.]+:53: no such host/lookup \1: no such host/'
}

PIDS=()
start_server() { # <mode> <port>
  python3 -u -I "$HERE/servers/scripted_tls_server.py" "$1" "$2" >"$OUTDIR/srv_$1.log" 2>&1 &
  PIDS+=($!)
  for _ in $(seq 1 100); do
    grep -q '^READY' "$OUTDIR/srv_$1.log" 2>/dev/null && return 0
    sleep 0.05
  done
  echo "server $1 failed to become ready" >&2
  return 1
}

cleanup() {
  if [ "$KEEP" = 0 ]; then
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
  fi
}
trap cleanup EXIT

run_case() { # <name> <cmd...>
  local name="$1"; shift
  local timeout_s="$1"; shift
  local out rc
  out=$(timeout "$timeout_s" "$@" 2>&1)
  rc=$?
  if [ $rc -eq 124 ]; then
    out="TIMEOUT
$out"
    rc=0 # record the hang itself, not the killer's code
  fi
  local norm
  norm=$(printf '%s' "$out" | normalize)
  local file="$GOLD/$name.txt"
  if [ "$RECORD" = 1 ]; then
    printf '%s\nexit=%s\n' "$norm" "$rc" > "$file"
    echo "recorded $name"
  else
    local expected
    expected=$(cat "$file" 2>/dev/null) || { echo "FAIL $name (no golden)"; echo "MISSING"; return 1; }
    local actual
    actual=$(printf '%s\nexit=%s' "$norm" "$rc")
    if [ "$actual" = "$expected" ]; then
      echo "PASS $name"
      return 0
    else
      echo "FAIL $name"
      diff <(echo "$expected") <(echo "$actual") | sed 's/^/    /'
      return 1
    fi
  fi
}

FAILS=0

# --- no server needed ---
run_case no-args        5 "$BIN"
run_case missing-host   5 "$BIN" -host ""
run_case bad-dns        10 "$BIN" -host nonexistent.invalid:443
run_case refused        10 "$BIN" -host 127.0.0.1:1
run_case bogus-flag     5 "$BIN" -bogus
run_case help-flag      5 "$BIN" --help
run_case missing-flag-arg 5 "$BIN" -host
run_case positional-arg 5 "$BIN" extra -host x

# --- scripted servers ---
start_server plaintext  "$PORT_BASE"; run_case plaintext  10 "$BIN" -host 127.0.0.1:$PORT_BASE
start_server tls13      $((PORT_BASE+1)); run_case tls13only 10 "$BIN" -host 127.0.0.1:$((PORT_BASE+1))
start_server alert      $((PORT_BASE+2)); run_case alert-handshake-failure 15 "$BIN" -host 127.0.0.1:$((PORT_BASE+2))
start_server close      $((PORT_BASE+3)); run_case close-after-handshake1 15 "$BIN" -host 127.0.0.1:$((PORT_BASE+3))
start_server hang       $((PORT_BASE+4)); run_case hang-after-handshake1 8  "$BIN" -host 127.0.0.1:$((PORT_BASE+4))

# --- vulnerable OpenSSL 1.1.1j (docker, from demo/) ---
# Requires the container from tests/README: docker start vuln-build && docker exec vuln-build <launch s_server>
# Skipped (not failed) when the container or its server is not available.
VULN_CID=$(docker inspect -f '{{.Id}}' vuln-build 2>/dev/null || true)
if [ -n "$VULN_CID" ]; then
  docker exec vuln-build bash -c "ps aux | grep -E 's_server|gdb|tail -f /dev/null' | grep -v grep | awk '{print \$2}' | xargs -r kill -9; sleep 1; \
    nohup bash -c 'tail -f /dev/null | LD_LIBRARY_PATH=/root/openssl_dir gdb -batch -ex run -ex bt --args /root/openssl_dir/apps/openssl s_server -accept 4432 -cert /root/server.pem -tls1_2 -www' > /tmp/s_server_vuln.log 2>&1 &" >/dev/null 2>&1
  VULN_IP=$(docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' vuln-build 2>/dev/null)
  vuln_ready=0
  for _ in $(seq 1 40); do
    if (exec 3<>"/dev/tcp/$VULN_IP/4432") 2>/dev/null; then vuln_ready=1; break; fi
    sleep 0.25
  done
  if [ "$vuln_ready" = 1 ]; then
    run_case vulnerable-openssl-1-1-1j 20 "$BIN" -host "$VULN_IP:4432"
  else
    echo "FAIL vulnerable-openssl-1-1-1j (server never came up)"
  fi
  # the server just crashed; relaunch so the next invocation also works
  docker exec vuln-build bash -c "ps aux | grep -E 's_server|gdb|tail -f /dev/null' | grep -v grep | awk '{print \$2}' | xargs -r kill -9; sleep 1; \
    nohup bash -c 'tail -f /dev/null | LD_LIBRARY_PATH=/root/openssl_dir gdb -batch -ex run -ex bt --args /root/openssl_dir/apps/openssl s_server -accept 4432 -cert /root/server.pem -tls1_2 -www' > /tmp/s_server_vuln.log 2>&1 &" >/dev/null 2>&1
else
  echo "SKIP vulnerable-openssl-1-1-1j (container 'vuln-build' not running)"
fi

exit $FAILS
