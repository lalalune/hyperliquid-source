#!/bin/bash
# Codegen-unit sweep: size of the out-of-line TxHashable::tx_hash per transaction type (negative results included).
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: sweep.sh SCRATCH_DIR}
rustc +1.95.0 -V
for f in t2930 t1559 t4844 t7702; do
  for n in 1 2 3 16; do
    d="$out/$f-$n"
    CARGO_TARGET_DIR="$d" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$n RUSTFLAGS= \
      cargo +1.95.0 rustc --release --locked --quiet --features $f --manifest-path "$p/harness/Cargo.toml" \
      --bin alloy_typed_tx_hash -- -A warnings
    sizes=$(nm -S --defined-only "$d/release/alloy_typed_tx_hash" | awk "/10TxHashable7tx_hash/ {print strtonum(\"0x\" \$2)}" | tr "\n" " ")
    echo "feature=$f codegen-units=$n out-of-line TxHashable::tx_hash sizes: ${sizes:-none (inlined into the OnceLock closure)}"
    rm -rf "$d"
  done
done
