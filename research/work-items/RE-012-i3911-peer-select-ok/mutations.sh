#!/usr/bin/env bash
# RE-012 #3911: each mutation of first_peer_response / FirstPeerResponse / into_result (or of the vectors) must
# build and fail the replay test. Run from the clone root. Offline, no network.
set -u
CRATE=src/net-utils
SRC=$CRATE/src/tcp/peer_response.rs
VEC=research/work-items/RE-012-i3911-peer-select-ok/vectors.tsv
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

run response_is_err "$SRC" 'PeerReply::Response(items) => Ok(items),' 'PeerReply::Response(items) => Err(PeerReply::Response(items)),'
run unconverted_is_ok "$SRC" '            other => Err(other),' '            PeerReply::Unconverted => Ok(vec![]),
            other => Err(other),'
run reversed_order "$SRC" 'inner: asks.into_iter().map(Box::pin).collect(),' 'inner: asks.into_iter().map(Box::pin).collect::<Vec<_>>().into_iter().rev().collect(),'
run first_only "$SRC" 'inner: asks.into_iter().map(Box::pin).collect(),' 'inner: asks.into_iter().take(1).map(Box::pin).collect(),'
run swap_remove "$SRC" 'drop(self.inner.remove(index));' 'drop(self.inner.swap_remove(index));'
run no_restart "$SRC" '                Err(_) => {}' '                Err(error) => return Poll::Ready(Err(error)),'
run rest_dropped "$SRC" 'Poll::Ready(Ok((items, std::mem::take(&mut self.inner))))' 'Poll::Ready(Ok((items, Vec::new())))'
run vector_no_repoll "$VEC" $'pending_err_ok\t0x2e\t0,1,0,2' $'pending_err_ok\t0x2e\t0,1,2'
run vector_rest "$VEC" $'second_ok\t0x2e\t0,1\t1\t1\t1\t0,2' $'second_ok\t0x2e\t0,1\t1\t1\t1\t2,0'
run vector_last_error "$VEC" $'\t\tlast\t' $'\t\tfirst\t'
echo "all mutations killed"
