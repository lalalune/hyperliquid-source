#!/bin/bash
set -eu
d=$(dirname "$0")
c=src/node115-risk-oracle-scaled-value
out=$1
cargo +1.95.0 build --offline --locked --release --lib --manifest-path "$c/Cargo.toml" --target-dir "$out"
rustc +1.95.0 --edition=2021 -O "$d/wrapped.rs" --extern "node115_risk_oracle_scaled_value=$out/release/libnode115_risk_oracle_scaled_value.rlib" -o "$out/wrapped"
"$out/wrapped"
