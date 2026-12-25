#!/bin/bash
set -euo pipefail
p=research/work-items/RE-009-node115-i11359-a
o=work/i11359-containers${1:-}
cargo build --locked --offline --manifest-path "$p/ignored-scalars/Cargo.toml" --target-dir "$o"
lib=$o/debug/deps
rmp=("$lib"/librmp_serde-*.rlib)
serde=("$lib"/libserde-*.rlib)
rustc --edition 2021 -O -C save-temps "$p/exchange-identifiers/keys.rs" -L "dependency=$lib" \
  --extern "serde=${serde[0]}" --extern "rmp_serde=${rmp[0]}" -o "$o/map"
