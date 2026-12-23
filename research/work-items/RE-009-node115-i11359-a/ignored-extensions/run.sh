#!/bin/bash
set -euo pipefail
p=research/work-items/RE-009-node115-i11359-a
out=work/i11359-ext
cargo build --offline --locked --manifest-path "$p/ignored-scalars/Cargo.toml" --target-dir "$out"
lib=$out/debug/deps
rmp=("$lib"/librmp_serde-*.rlib)
serde=("$lib"/libserde-*.rlib)
rustc --edition 2021 -O "$p/ignored-extensions/ext.rs" -L "dependency=$lib" \
  --extern "serde=${serde[0]}" --extern "rmp_serde=${rmp[0]}" -o "$out/test-ext"
python3 -B "$p/ignored-extensions/replay.py" "$out/test-ext"
