#!/usr/bin/env bash
# Reconstruction and vector mutations for RE-012-i3911-outbound-worker-replay: each must fail the replay test.
set -u
cd "$(git rev-parse --show-toplevel)"
P=research/work-items/RE-012-i3911-outbound-worker-replay
F=src/net-utils/src/tcp/client.rs
V=$P/vectors.tsv
run() {
  CARGO_HOME=$PWD/work/cargo-empty CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
    --manifest-path src/net-utils/Cargo.toml --features tcp-client --lib outbound_send_matches_the_115_worker_replay 2>&1 \
    | grep -E "^test result" || echo "build failed"
}
mutate() {  # file, description, python replacement (old, new)
  local file=$1 name=$2 old=$3 new=$4
  cp "$file" work/i3911-mutation.bak
  python3 - "$file" "$old" "$new" <<'PY'
import sys
p, old, new = sys.argv[1:]
s = open(p).read()
assert s.count(old) == 1, (old, s.count(old))
open(p, "w").write(s.replace(old, new))
PY
  printf '%-40s %s\n' "$name" "$(run)"
  cp work/i3911-mutation.bak "$file"
}
before=$(sha256sum $F $V)
echo "baseline $(run)"
mutate $F "connect seconds 3.0" "self.client.connect(2.0)" "self.client.connect(3.0)"
mutate $F "write seconds 21.0" "self.client.write(payload, 20.0)" "self.client.write(payload, 21.0)"
mutate $F "stale gate >= 5.0" "if age(now(), queued) > 5.0 {" "if age(now(), queued) >= 5.0 {"
mutate $F "cooldown <= 2.0" "age(now(), last) < 2.0" "age(now(), last) <= 2.0"
mutate $F "fence queued <= start" "queued < start" "queued <= start"
mutate $F "no drop reset on connect" "        self.failed_at = None;
        self.dropped = 0;" "        self.failed_at = None;"
mutate $F "fence on first connect" "if self.failed_at.is_some() || self.connected_before {" "if true {"
mutate $F "failure checks cache every time" "        if self.failed_at.is_none() {
            arguments();
        }" "        arguments();"
mutate $F "write error not counted" "            drop(error);
            return self.drop_item();" "            drop(error);
            return false;"
mutate $V "vector: dropped count" "3 1 0 - - 1 1 1
send_two" "3 1 1 - - 1 1 1
send_two"
mutate $V "vector: write seconds" "q10@0/1000;c;w15	P3	68797065726c69717569 0 1000 2:ok 20 " "q10@0/1000;c;w15	P3	68797065726c69717569 0 1000 2:ok 21 "
[ "$before" = "$(sha256sum $F $V)" ] && echo "restored: client.rs and vectors.tsv unchanged"
