#!/usr/bin/env bash
# Mutation check: inject plausible porting bugs
# one at a time, confirm the golden suite catches each, restore.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
cd "$ROOT/rust"
CARGO=~/.cargo/bin/cargo

run_suite() {
  $CARGO build -q 2>/dev/null
  bash "$HERE/run_baseline.sh" "$ROOT/rust/target/debug/riptl" 2>/dev/null | grep -cE "^FAIL" | tr -d ' '
}

declare -a NAMES=() RESULTS=()

# Patch files for each mutation (applied with python3).
M1="
src = open('src/prf.rs').read()
old = '    seed.extend_from_slice(server_random);\n    seed.extend_from_slice(client_random);'
assert old in src, 'M1 target not found'
src = src.replace(old, '    seed.extend_from_slice(client_random);\n    seed.extend_from_slice(server_random);', 1)
open('src/prf.rs','w').write(src)
"

M2="
src = open('src/handshake_client.rs').read()
old = 'hello.supported_signature_algorithms_cert =\n                supported_signature_algorithms().to_vec();'
assert old in src, 'M2 target not found'
src = src.replace(old, 'hello.supported_signature_algorithms =\n                supported_signature_algorithms().to_vec();', 1)
open('src/handshake_client.rs','w').write(src)
"

M3="
src = open('src/conn.rs').read()
old = 'aad_header[3] = (payload_len >> 8) as u8;\n                aad_header[4] = payload_len as u8;'
assert old in src, 'M3 target not found'
new = 'let wire_len = payload_len + 8 + 16;\n                aad_header[3] = (wire_len >> 8) as u8;\n                aad_header[4] = wire_len as u8;'
src = src.replace(old, new, 1)
open('src/conn.rs','w').write(src)
"

check_mutation() { # <name> <patch script>
  local name="$1" patch="$2"
  NAMES+=("$name")
  echo "=== mutation: $name"
  mkdir -p /tmp/mutation_backup
  cp -r src /tmp/mutation_backup/
  if python3 -c "$patch"; then
    local fails
    fails=$(run_suite)
    RESULTS+=("$fails")
    echo "--- FAILs after mutation: $fails"
  else
    echo "--- patch failed to apply"
    RESULTS+=("PATCH-ERR")
  fi
  # restore from backup (files may be untracked; git checkout is not enough)
  rm -rf src
  cp -r /tmp/mutation_backup/src src
  rm -rf /tmp/mutation_backup
}

check_mutation "prf: key-expansion seed order swapped" "$M1"
check_mutation "cve-trigger: sig_algs sent instead of sig_algs_cert on reneg" "$M2"
check_mutation "go-quirk: GCM AAD length uses wire length instead of plaintext length" "$M3"

# rebuild the pristine binary so later suites don't test a mutated artifact
$CARGO build -q 2>/dev/null

echo
echo "=== mutation results (FAIL count while mutated; evidence catches = >0)"
caught=0
for i in "${!NAMES[@]}"; do
  printf '%-60s FAILs=%s\n' "${NAMES[$i]}" "${RESULTS[$i]}"
  if [ "${RESULTS[$i]}" != "0" ] && [ "${RESULTS[$i]}" != "PATCH-ERR" ]; then
    caught=$((caught+1))
  fi
done
echo "caught: $caught / ${#NAMES[@]}"
[ "$caught" -eq "${#NAMES[@]}" ]
