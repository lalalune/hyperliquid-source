#!/usr/bin/env bash
set -eu
dir=work/volume-pairs/a
cargo +1.95.0 test --offline --release --locked -j4 --manifest-path "$dir/harness/Cargo.toml" \
    --target-dir "$dir/out" --bin hl_node115_stake_rmp -- --exact byte_sequence
