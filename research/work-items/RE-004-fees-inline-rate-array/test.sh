#!/usr/bin/env bash
set -eu
d=work/fees-array-jem/test
mkdir -p "$d/harness"
cp -r work/fees-array-jem/a/harness/. "$d/harness"
mkdir -p "$d/rmp"
cp -r work/fees-array-jem/a/rmp/. "$d/rmp"
cat research/work-items/RE-004-fees-rate-array-rmp/checks.rs >>"$d/harness/src/main.rs"
cargo +1.95.0 test --release --offline --locked -j3 --manifest-path "$d/harness/Cargo.toml" \
    --target-dir "$d/out" --bin reserve_accumulator_rmp -- --exact rate_map_wire
