#!/usr/bin/env bash
# Compile two independent copies and one attribution control. No executable runs.
set -euo pipefail
base=research/work-items/RE-001
for mode in first repeat control byte1 byte2; do
    out=$1/$mode
    mkdir -p "$out/base/src/l1_map"
    cp "$base-foundation-insert-2dc17f0/main.rs" "$base-foundation-entry-2dba5e0/allocator.rs" "$out/"
    cp "$base-node115-foundation-l1map-insert-calls/src/l1_map/"{entry,mod}.rs "$out/base/src/l1_map/"
    (cd "$out" && python3 -) < "$base-foundation-insert-2dc2a60/borrow.py"
    if [[ $mode == byte* ]]; then
        sed -i 's/pub type Value = Vec<u64>;/pub type Value = Vec<u8>;/' "$out/main.rs"
    fi
    if [[ $mode != control ]]; then
        sed -i '/pub fn insert(.*mut self, value/i\    #[inline(always)]' "$out/base/src/l1_map/entry.rs"
    fi
    (cd "$out" && rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256 -Csymbol-mangling-version=v0 \
        -Csave-temps -Clto=thin -Clink-arg=-Wl,--unresolved-symbols=ignore-all \
        --crate-name=probe --cfg vector main.rs)
done
