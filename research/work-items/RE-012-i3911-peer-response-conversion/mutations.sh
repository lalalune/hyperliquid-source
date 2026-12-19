#!/usr/bin/env bash
# RE-012 #3911: each mutation of convert_peer_payloads (or of the vectors) must
# build and fail the replay test. Run from the clone root. Offline, no network.
set -u
CRATE=src/net-utils
SRC=$CRATE/src/tcp/peer_response.rs
VEC=research/work-items/RE-012-i3911-peer-response-conversion/vectors.tsv
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target-peer-response}
TEST="cargo +1.95.0 test --offline --locked --manifest-path $CRATE/Cargo.toml --features peer-response --lib peer_response"
backup=$(mktemp)
vbackup=$(mktemp)
cp "$SRC" "$backup"
cp "$VEC" "$vbackup"
restore() { cp "$backup" "$SRC"; cp "$vbackup" "$VEC"; }
trap restore EXIT

$TEST >/dev/null 2>&1 || { echo "baseline test fails"; exit 1; }

run() {
  local name=$1 file=$2 from=$3 to=$4
  restore
  python3 - "$file" "$from" "$to" <<'EOF'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
if text.count(old) != 1:
    sys.exit("mutation anchor not unique: %r" % old)
open(path, "w").write(text.replace(old, new))
EOF
  [ $? -eq 0 ] || { echo "$name: anchor missing"; exit 1; }
  if ! cargo +1.95.0 build --offline --locked --manifest-path $CRATE/Cargo.toml --features peer-response --lib >/dev/null 2>&1; then
    echo "$name: does not build"; exit 1
  fi
  if $TEST >/dev/null 2>&1; then
    echo "$name: SURVIVED"; exit 1
  fi
  echo "$name: killed"
}

run max_299 "$SRC" 'MAX_PEER_PAYLOADS: usize = 300' 'MAX_PEER_PAYLOADS: usize = 299'
run empty_accepted "$SRC" '(1..=MAX_PEER_PAYLOADS)' '(0..=MAX_PEER_PAYLOADS)'
run none_skipped "$SRC" 'map_while(|entry| entry)' 'flatten()'
run none_rejects "$SRC" 'map_while(|entry| entry)' 'map(|entry| entry.unwrap())'
run no_hash_check "$SRC" 'if digest != want {' 'if false {'
run first_round_checked "$SRC" 'if index > 0 && payload' 'if payload'
run round_not_saturating "$SRC" 'payload.round().saturating_add(1) <= floor' 'payload.round().wrapping_add(1) <= floor'
run round_plain_lt "$SRC" 'payload.round().saturating_add(1) <= floor' 'payload.round() < floor'
run round_off_by_one "$SRC" 'payload.round().saturating_add(1) <= floor' 'payload.round().saturating_add(1) < floor'
run no_count_check "$SRC" 'if hashes.len() != txs.len() {' 'if false {'
run no_tx_hash_check "$SRC" '.any(|(expected, tx)| keccak256((**tx).as_ref()) != *expected)' '.any(|_| false)'
run link_not_followed "$SRC" 'want = *payload.link();' ''
run hash_is_link "$SRC" '            hash: digest,' '            hash: want,'
run vector_round_floor "$VEC" $'round_below_floor\tnone' $'round_below_floor\tsome'
run vector_cap "$VEC" $'len_300\tsome\t300\t512' $'len_300\tsome\t300\t300'
run vector_last_ref "$VEC" $'payload_tail,input_iter\t0,0' $'payload_tail,input_iter\t1,1'
echo "all mutations killed"
