#!/usr/bin/env bash
# Build the vaults harnesses whose objects feed replay.py. Usage: build.sh <out dir>
set -eu
export CARGO_INCREMENTAL=0
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=-Csave-temps
out=${1:?pass an output directory}
mkdir -p "$out"
here=research/work-items
for i in 40 41 43 44 45 46; do
  case "$i" in
  40) p=RE-007-node115-vaults-identity-batch-8;;
  41) p=RE-001-node115-state-json-readers;;
  43) p=RE-001-i3925-vaults-relationship-json;;
  44) p=RE-001-i3925-vaults-user-state-json;;
  45) p=RE-007-node115-vaults-identity-batch-1;;
  46) p=RE-001-i3925-p01-relationship-pretty-json;;
  esac
  cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu \
    --manifest-path $here/$p/harness/Cargo.toml --target-dir "$out/b$i" -j4 >"$out/build$i" 2>&1 \
    || { echo "build $i $p failed"; tail -5 "$out/build$i"; }
  echo "$i $p $(tail -1 "$out/build$i")"
done
