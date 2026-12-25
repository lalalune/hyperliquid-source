#!/bin/bash
# build.sh collect|again: compile this packet offline and read the functions of cases.json from the post-LTO objects.
# "collect" writes compiled/plain.json, "again" compares a further build with it. Needs $CARGO_TARGET_DIR; nothing is linked or run.
set -euo pipefail
cd "$(dirname "$0")"; how=$1
export CARGO_INCREMENTAL=0 CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$PWD/../RE-012-node115-tcp-write-polls/link.sh
rustc +1.95.0 -V
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu 2>&1 | grep -E '^error|Finished' -A8 | sed 's/ in [0-9.ms ]*$//'
objs=$(ls -d "$CARGO_TARGET_DIR"/x86_64-unknown-linux-gnu/release/deps/h-*.objs)
python3 -B verify.py --$how plain "$objs"
rm -rf "$CARGO_TARGET_DIR"/x86_64-unknown-linux-gnu/release/deps/h-*
