#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
for variant in a b; do
    dir=work/volume-pairs/$variant
    mkdir -p "$dir/harness"
    cp -r research/work-items/RE-004-node115-fee-day-parent-owned-rmp/harness/. "$dir/harness"
    cp "$p/pair.rs" "$dir/harness/src/main.rs"
    cargo +1.95.0 rustc --offline --release --locked -j4 --manifest-path "$dir/harness/Cargo.toml" \
        --target-dir "$dir/out" -- -Csave-temps
done
