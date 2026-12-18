#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
dir=work/fees-rate-tuple/test
mkdir -p "$dir/harness"
cp -r research/work-items/RE-004-node115-fee-day-parent-owned-rmp/harness/. "$dir/harness"
cat "$p/rates.rs" "$p/checks.rs" > "$dir/harness/src/main.rs"
cargo +1.95.0 test --release --offline --locked -j4 --manifest-path "$dir/harness/Cargo.toml" \
    --target-dir work/fees-rate-tuple/a/out --bin hl_node115_stake_rmp -- --exact rate_map_wire
