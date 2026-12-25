#!/usr/bin/env bash
# Build the vaults harnesses listed in builds.txt for replay.py. Usage: build.sh <out dir>. rustc/cargo 1.95.0, offline.
# Each harness goes to <out>/b<packet>; a build that fails is reported and left out.
set -u
export CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-Csave-temps
out=${1:?pass an output directory}
mkdir -p "$out"
here=research/work-items/RE-001-i3925-vaults-rodata-literals-wave2
while read -r p; do
  [ -n "$p" ] || continue
  if cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu \
      --manifest-path research/work-items/$p/harness/Cargo.toml --target-dir "$out/b$p" -j4 >"$out/b$p.log" 2>&1; then
    echo "ok $p"
  else
    echo "FAILED $p: $(grep -m1 ^error "$out/b$p.log")"
  fi
done < "$here/builds.txt"
