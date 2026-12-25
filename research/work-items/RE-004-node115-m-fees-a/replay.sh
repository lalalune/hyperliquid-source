#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-004-node115-m-fees-a
d=work/m-fees-a/build
mkdir -p "$d/harness"
cp -R research/work-items/RE-004-node115-fee-day-parent-owned-rmp/harness/. "$d/harness/"
cp "$p/rates.rs" "$d/harness/src/main.rs"
export RUSTFLAGS='-C save-temps'
opts=(--release --locked --offline -j2 --manifest-path "$d/harness/Cargo.toml" --target-dir "$d/out")
cargo +1.95.0 rustc "${opts[@]}" -- -Ccodegen-units=7 -Cllvm-args=-inline-threshold=390 -Cllvm-args=-inlinecold-threshold=100
python3 -B "$p/compare.py" "${@}"
sed 's/FeeRateMapSerde((a, b, c, d))/FeeRateMapSerde(Lanes([a, b, c, d]))/' \
    research/work-items/RE-004-fees-rate-tuple/checks.rs >> "$d/harness/src/main.rs"
cargo +1.95.0 test "${opts[@]}" --bin hl_node115_stake_rmp -- --exact rate_map_wire
