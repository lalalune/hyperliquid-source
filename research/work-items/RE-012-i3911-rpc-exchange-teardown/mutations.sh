#!/bin/bash
# Run from the clone root (RE-012-i3911-rpc-exchange-teardown). Each mutation must make the
# exchange teardown test fail; files are restored.
set -u
P=research/work-items/RE-012-i3911-rpc-exchange-teardown
T="cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features tcp-client --lib exchange_matches_the_115_teardown_replay"
export CARGO_HOME=$PWD/work/cargo-empty CARGO_TARGET_DIR=work/target
run() { # name file old new
  name=$1; file=$2; old=$3; new=$4
  cp "$file" work/exchange-teardown-mutation.bak
  python3 - "$file" "$old" "$new" <<'PY'
import sys
p, old, new = sys.argv[1:]
s = open(p).read()
assert s.count(old) >= 1, (p, old)
open(p, "w").write(s.replace(old, new))
PY
  if $T >/dev/null 2>&1; then echo "MUTATION SURVIVED: $name"; else echo "mutation fails the test: $name"; fi
  cp work/exchange-teardown-mutation.bak "$file"
}
V=$P/vectors.tsv
run vector_alert_text $V "7463702072656164" "7463702072656165"
run vector_ok_keeps_stream $V "	0	1	1" "	-	1	1"
run vector_description_kept $V "	-	1	1" "	-	0	1"
run vector_over_limit_text $V "[len: 40000001] @ [max_len: 40000000]	" "[len: 40000001] @ [max_len: 40000001]	"
C=src/net-utils/src/tcp/client.rs
run keep_connection $C "        client.request(encode, alert, decode).await
    }" "        let result = client.request(encode, alert, decode).await;
        std::mem::forget(client);
        result
    }"
run drop_alert $C "client.request(encode, alert, decode).await" "client.request(encode, super::asynchronous::ignore_alert, decode).await"
run encode_before_connect $C "        let mut client = Self::new(address, description);" "        let encode = {
            let bytes = encode();
            move || bytes
        };
        let mut client = Self::new(address, description);"
$T 2>&1 | grep "test result"
