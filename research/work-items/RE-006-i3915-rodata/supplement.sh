#!/usr/bin/env bash
# Two JSON reader configurations from the inventory extension. All code is
# compiled offline, without running any resulting executable.
set -euo pipefail
out=$(realpath -m "$1")
root=$(realpath "${2:-.}")
d="$root/research/work-items/RE-010-i3919-exchange-state-readers/harness"
cpu=x86_64-unknown-linux-gnu
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true -Cllvm-args=-threads=2"
base=rmp,json,book,exchange,fam_a_decode/sizes
for mode in lo10 hi16; do
  if [[ $mode == lo10 ]]; then
    units=10
    features=$base,walk-lo
  else
    units=16
    features=$base,second,walk-hi
  fi
  CARGO_TARGET_DIR="$out/$mode" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units \
    cargo +1.95.0 build --target "$cpu" --release --offline --locked -j2 \
      --manifest-path "$d/Cargo.toml" -p fam_a_decode_bin --no-default-features --features "$features"
done
