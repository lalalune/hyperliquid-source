#!/bin/bash
# Run from the clone root (RE-012-i3911-client-read-replay). Each mutation must make the read replay test fail; files are restored.
set -u
P=research/work-items/RE-012-i3911-client-read-replay
T="cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features tcp-client --lib read_replay_115"
export CARGO_HOME=$PWD/work/cargo-empty CARGO_TARGET_DIR=work/target
run() { # name file python-replacement
  name=$1; file=$2; old=$3; new=$4
  cp "$file" work/read-replay-mutation.bak
  python3 - "$file" "$old" "$new" <<'PY'
import sys
p, old, new = sys.argv[1:]
s = open(p).read()
assert s.count(old) >= 1, (p, old)
open(p, "w").write(s.replace(old, new))
PY
  if $T >/dev/null 2>&1; then echo "MUTATION SURVIVED: $name"; else echo "mutation fails the test: $name"; fi
  cp work/read-replay-mutation.bak "$file"
}
V=$P/vectors.tsv
run vector_decode_limit $V ":40000000:1" ":40000001:1"
run vector_invalidated_flag $V "	1
read_io_error" "	0
read_io_error"
run vector_read_requested $V "R:9:5+13:9:18	" "R:9:5+13:9:17	"
run vector_alert_text $V "7463702072656164" "7463702072656165"
C=src/net-utils/src/tcp/client.rs
run write_seconds $C "self.write(&encode()?, 2.0)" "self.write(&encode()?, 3.0)"
run read_limit $C "read_response_with_alert(40_000_000, 6.0" "read_response_with_alert(40_000_001, 6.0"
run read_seconds $C "read_response_with_alert(40_000_000, 6.0" "read_response_with_alert(40_000_000, 7.0"
run read_invalidation $C "        let result = self.read_inner(limit, seconds, true, alert, decode).await;
        if result.is_err() {
            self.stream = None;
        }" "        let result = self.read_inner(limit, seconds, true, alert, decode).await;"
run decode_mode $C "self.read_inner(limit, seconds, true, alert, decode)" "self.read_inner(limit, seconds, false, alert, decode)"
run read_label $C "TcpClient read {}" "TcpClient Read {}"
run timed_header $C "stream.read_bytes(false, &self.description" "stream.read_bytes(true, &self.description"
$T 2>&1 | grep "test result"
