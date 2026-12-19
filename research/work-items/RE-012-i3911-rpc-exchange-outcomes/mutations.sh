#!/bin/bash
# Run from the clone root (RE-012-i3911-rpc-exchange-outcomes). Each mutation must make the
# ask_peer tests fail at run time (a build failure is reported separately); every file is
# restored afterwards.
set -u
P=research/work-items/RE-012-i3911-rpc-exchange-outcomes
T="cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features tcp-client --lib ask_peer"
export CARGO_HOME=$PWD/work/cargo-empty CARGO_TARGET_DIR=work/target
run() { # name file old new [old new ...]
  name=$1; file=$2; shift 2
  cp "$file" work/ask-peer-mutation.bak
  python3 - "$file" "$@" <<'PY'
import sys
p, *pairs = sys.argv[1:]
s = open(p).read()
for old, new in zip(pairs[::2], pairs[1::2]):
    assert s.count(old) == 1, (p, old)
    s = s.replace(old, new)
open(p, "w").write(s)
PY
  out=$($T 2>&1)
  if grep -q "test result: FAILED" <<<"$out"; then echo "mutation fails the test: $name"
  elif grep -q "test result: ok" <<<"$out"; then echo "MUTATION SURVIVED: $name"
  else echo "MUTATION DOES NOT BUILD: $name"; fi
  cp work/ask-peer-mutation.bak "$file"
}
V=$P/vectors.tsv
run vector_tag $V "R	0x14	" "R	0x11	"
run vector_record_word $V "Peer response	0x0	0" "Peer response	0x1	0"
run vector_timeout_text $V "6c753a3a74696d656f75742061736b5f70656572" "6c753a3a74696d656f75742061736b5f70656571"
C=src/net-utils/src/tcp/ask_peer.rs
run seconds $C "ASK_PEER_SECONDS: f64 = 3.0" "ASK_PEER_SECONDS: f64 = 3.5"
run label $C "ASK_PEER_LABEL: &str = \"ask_peer\"" "ASK_PEER_LABEL: &str = \"askpeer\""
run prefix $C "\"RPC request error: {error}\"" "\"RPC request error {error}\""
run alternate_display $C "\"RPC request error: {error}\"" "\"RPC request error: {error:#}\""
run decoded_none $C "Ok(None) => PeerReply::Undecoded" "Ok(None) => PeerReply::Unconverted"
run converted_none $C "map_or(PeerReply::Unconverted, PeerReply::Response)" "map_or(PeerReply::Undecoded, PeerReply::Response)"
run last_element $C "last: items.last()," "last: items.first(),"
run record_length $C "len: items.len()," "len: items.len().max(1),"
run timeout_prefix $C "PeerReply::Error(error.to_string())" "PeerReply::Error(format!(\"RPC request error: {error}\"))"
# The crate forbids unsafe code: an unlocked writer gets a moved-out copy of the node.
SIG=") -> PeerReply<E> {"
DEF=") -> PeerReply<E>
where
    R: Default,
{"
run record_unlocked $C "$SIG" "$DEF" "record(&mut node.lock(), summary);" "let mut taken = std::mem::take(&mut *node.lock());
            record(&mut taken, summary);
            *node.lock() = taken;"
run timeout_unlocked $C "$SIG" "$DEF" "record(&mut node.lock(), PeerRecord::TimedOut);" "let mut taken = std::mem::take(&mut *node.lock());
            record(&mut taken, PeerRecord::TimedOut);
            *node.lock() = taken;"
# The request future outlives the timeout and is dropped only when ask_peer returns.
run timed_future_outlives_record $C "    let timed = timeout(duration_from_seconds(ASK_PEER_SECONDS), async {
        match request.await {" "    let mut request = std::pin::pin!(request);
    let timed = timeout(duration_from_seconds(ASK_PEER_SECONDS), async {
        match request.as_mut().await {"
$T 2>&1 | grep "test result"
