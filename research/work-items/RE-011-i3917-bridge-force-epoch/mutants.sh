#!/bin/bash
# Rust mutation controls for RE-011-i3917-bridge-force-epoch. Each mutant edits src/hl-node/src/force_epoch.rs,
# runs the oracle replay and the block tests, and is reverted.
cd "$(git rev-parse --show-toplevel)"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=$PWD/work/target-hl
F=src/hl-node/src/force_epoch.rs
cp $F work/force_epoch.rs.orig
mutate() {
  echo "# Rust mutation: $1"
  python3 - "$F" "$2" "$3" <<'PY'
import sys
p, a, b = sys.argv[1:]
s = open(p).read()
assert s.count(a) == 1, a
open(p, 'w').write(s.replace(a, b))
PY
  (cd src/hl-node && cargo +1.95.0 test --offline --locked --test force_epoch 2>&1; cargo +1.95.0 test --offline --locked --lib -- force_epoch::tests 2>&1) \
    | grep -E "^test .*(ok|FAILED)$|panicked at|^  left|^ right" | sed 's/ (.*)//'
  cp work/force_epoch.rs.orig $F
}
mutate "weight by count (stake() = 1)" "        self.power()" "        1"
mutate "weight by the first delegation only" "        self.power()" "        self.stakes.values().next().copied().unwrap_or(0)"
mutate "no round after success" "        let _ = bridge.open_signature_round(epoch);" "        let _ = epoch;"
mutate "mainnet mode byte (3) for every chain" "Some(&request.rows), chain as u8)" "Some(&request.rows), 3)"
git diff --quiet -- $F && echo "force_epoch.rs restored"
