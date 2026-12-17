#!/bin/bash
set -euo pipefail
mkdir -p work/target-deps
tmp=$(mktemp -d "$PWD/work/target-deps/chrono.XXXXXXXX")
git archive 49b0cdedb29d399e84b3b7ed8f6bf34f787238d5 src | tar -x -C "$tmp"
cp research/work-items/RE-002-node115-deps-wave-copies/chrono.rs "$tmp/"
export CARGO_TARGET_DIR="$tmp/build"
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin
cargo +1.95.0 test --offline --locked --release --manifest-path "$tmp/src/node115-base/Cargo.toml"
d="$CARGO_TARGET_DIR/release/deps"
out="$tmp/size"
mkdir -p "$out"
libs=("$d"/libchrono-*.rlib)
test "${#libs[@]}" = 1
rustc +1.95.0 --edition=2024 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie \
    -C codegen-units=16 --out-dir "$out" -L "dependency=$d" --extern "chrono=${libs[0]}" \
    -C lto=thin -C save-temps --crate-name chrono_size "$tmp/chrono.rs"
nm -SC --radix=d "$out/chrono_size" | grep DelayedFormat
