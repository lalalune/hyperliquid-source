#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
for variant in a b; do
    dir=work/fees-rate-tuple/$variant
    mkdir -p "$dir/harness"
    cp -r research/work-items/RE-004-node115-fee-day-parent-owned-rmp/harness/. "$dir/harness"
    cp "$p/rates.rs" "$dir/harness/src/main.rs"
    RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --locked --offline -j4 \
        --manifest-path "$dir/harness/Cargo.toml" --target-dir "$dir/out" -- -Ccodegen-units=7
done
