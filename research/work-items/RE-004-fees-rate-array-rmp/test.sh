#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
d=work/fees-rate-array/test
mkdir -p "$d/harness"
cp -r research/work-items/RE-004-node115-fee-day-parent-owned-rmp/harness/. "$d/harness"
cat "$p/rates.rs" "$p/checks.rs" >"$d/harness/src/main.rs"
RUSTFLAGS='-C save-temps' cargo +1.95.0 test --locked --offline --release -j4 \
    --manifest-path "$d/harness/Cargo.toml" --target-dir work/fees-rate-array/test/out \
    --bin hl_node115_stake_rmp -- --exact rate_map_wire
