#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-checkpoint-set-debug
out=$1
rustfmt +1.95.0 --edition 2024 --check "$p/names.rs" "$p/traverse.rs"
for src in names traverse; do
    units=16
    if [[ $src == traverse ]]; then units=1; fi
    mkdir -p "$out/$src"
    rustc +1.95.0 "$p/$src.rs" --crate-name scan_debug --edition=2024 -C opt-level=3 \
        -C overflow-checks=yes -C lto=thin -C codegen-units="$units" -C strip=debuginfo \
        -C llvm-args="-inline-threshold=275 -import-instr-limit=220 -import-instr-evolution-factor=0.1" \
        -C save-temps --out-dir "$out/$src"
done
