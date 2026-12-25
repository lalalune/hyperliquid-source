#!/usr/bin/env bash
# Build the model twice into fresh directories. Usage from the repository root: bash build.sh work/A work/B
set -euo pipefail
p=research/work-items/RE-012-i3911-gossip-request-inlined
export CARGO_INCREMENTAL=0 CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=$PWD/$p/cc
for d in "$1" "$2"; do
  mkdir "$d"
  CARGO_TARGET_DIR=$PWD/$d cargo +1.95.0 build -j4 --manifest-path $p/Cargo.toml --release --offline --locked --target x86_64-unknown-linux-gnu
done
