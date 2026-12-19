#!/usr/bin/env bash
# RE-012 #3911: each mutation of peers_to_ask / ask_peers / PEERS_ASKED (or of the vectors) must build and fail
# the producer replay test. Run from the clone root. Offline, no network.
set -u
CRATE=src/net-utils
SRC=$CRATE/src/tcp/peer_response.rs
VEC=research/work-items/RE-012-i3911-peer-ask-producer/vectors.tsv
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-work/target-peer-response}
TEST="cargo +1.95.0 test --offline --locked --manifest-path $CRATE/Cargo.toml --features peer-response --lib peer_response::ask_producer_115"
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
  python3 - "$file" "$from" "$to" <<'PY'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
if text.count(old) != 1:
    sys.exit("mutation anchor not unique: %r" % old)
open(path, "w").write(text.replace(old, new))
PY
  [ $? -eq 0 ] || { echo "$name: anchor missing"; exit 1; }
  if ! cargo +1.95.0 build --offline --locked --manifest-path $CRATE/Cargo.toml --features peer-response --lib >/dev/null 2>&1; then
    echo "$name: does not build"; exit 1
  fi
  if $TEST >/dev/null 2>&1; then
    echo "$name: SURVIVED"; exit 1
  fi
  echo "$name: killed"
}

run take_before_filter "$SRC" '        .filter(|candidate| candidate != own)
        .take(limit)' '        .take(limit)
        .filter(|candidate| candidate != own)'
run keep_own "$SRC" '.filter(|candidate| candidate != own)' '.filter(|_| true)'
run dedup "$SRC" '        .take(limit)
        .collect()
}' '        .take(limit)
        .fold(Vec::new(), |mut v, c| { if !v.contains(&c) { v.push(c); } v })
}'
run limit_three "$SRC" 'pub const PEERS_ASKED: usize = 2;' 'pub const PEERS_ASKED: usize = 3;'
run limit_one "$SRC" 'pub const PEERS_ASKED: usize = 2;' 'pub const PEERS_ASKED: usize = 1;'
run reversed "$SRC" '        .into_iter()
        .map(ask)
        .collect();' '        .into_iter()
        .rev()
        .map(ask)
        .collect();'
run empty_is_some "$SRC" '    if asks.is_empty() {
        None' '    if false {
        None'
run vector_self_counts "$VEC" $'self_first\tS,A,B\t2\t3\tA,B' $'self_first\tS,A,B\t2\t3\tA'
run vector_near16_excluded "$VEC" $'near_byte16\tS,S16\t2\t2\tS16' $'near_byte16\tS,S16\t2\t2\t'
run vector_dedup "$VEC" $'duplicates_kept\tA,A,B\t2\t3\tA,A' $'duplicates_kept\tA,A,B\t2\t3\tA,B'
echo "all mutations killed"
