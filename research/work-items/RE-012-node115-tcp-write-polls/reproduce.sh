#!/bin/bash
# Build both model workspaces twice and replay them against node #115 (static only).
# Run from the repository root. Writes the packet's offline.log.
set -euo pipefail
p=research/work-items/RE-012-node115-tcp-write-polls
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-3}
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$PWD/$p/link.sh
log=$p/offline.log
{
  echo "\$ rustc +1.95.0 -V"; rustc +1.95.0 -V
  echo "\$ cargo +1.95.0 -V"; cargo +1.95.0 -V
  for v in body timed; do
    for r in a b; do
      echo "\$ CARGO_TARGET_DIR=work/wp-$v-$r cargo +1.95.0 build --manifest-path $p/$v/Cargo.toml --release --offline --locked --target x86_64-unknown-linux-gnu"
      CARGO_TARGET_DIR=work/wp-$v-$r cargo +1.95.0 build --manifest-path $p/$v/Cargo.toml \
        --release --offline --locked --target x86_64-unknown-linux-gnu 2>&1 | grep -E '^error|Finished' | sed 's/ in [0-9.]*s$//'
    done
  done
  echo "\$ python3 -B $p/replay.py work/wp-body-a work/wp-body-b work/wp-timed-a work/wp-timed-b"
  python3 -B $p/replay.py work/wp-body-a work/wp-body-b work/wp-timed-a work/wp-timed-b
} > $log 2>&1
cat $log
