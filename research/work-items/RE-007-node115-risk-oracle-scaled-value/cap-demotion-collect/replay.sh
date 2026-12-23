#!/bin/bash
set -eu
d=$(dirname "$0")
out=$2
python3 -B "$d/demote.py" "$1"
cargo +1.95.0 build --offline --locked --release --lib --manifest-path src/node115-risk-oracle-scaled-value/Cargo.toml --target-dir "$out"
rustc +1.95.0 --edition=2021 -O "$d/boundary.rs" --extern "node115_risk_oracle_scaled_value=$out/release/libnode115_risk_oracle_scaled_value.rlib" -o "$out/boundary"
"$out/boundary"
