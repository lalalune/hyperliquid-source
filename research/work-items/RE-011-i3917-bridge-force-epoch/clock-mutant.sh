#!/bin/bash
# Rust mutation control for the block clock (RE-011-i3917-bridge-force-epoch): the clock of before this change,
# year << 13 | ordinal << 4 with the flag nibble zero. Run from the repository root; the file is restored.
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_TARGET_DIR=$PWD/work/target-hl
F=src/hl-node/src/block_actions.rs
cp $F work/block_actions.rs.orig
echo "# Rust mutation: block clock without the calendar flags"
python3 - "$F" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
a = "        date => date as i32,\n"
assert s.count(a) == 1
open(p, "w").write(s.replace(a, "        _ => at.year() << 13 | (at.ordinal() as i32) << 4,\n"))
PY
(cd src/hl-node && cargo +1.95.0 test --offline --locked --no-fail-fast --lib --test force_epoch -- clock cold 2>&1) \
  | grep -E "^test .*(ok|FAILED)$|panicked at|^  left|^ right"
cp work/block_actions.rs.orig $F
