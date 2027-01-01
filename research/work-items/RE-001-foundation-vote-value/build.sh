#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
d=research/work-items/RE-001-foundation-vote-value
triple=x86_64-unknown-linux-gnu
export CARGO_BUILD_JOBS=4 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for out in "$1" "$2"; do
    CARGO_TARGET_DIR="$PWD/$out" cargo +1.95.0 build --release --locked --offline --target "$triple" \
        --manifest-path research/work-items/RE-008-alt-vote-trackers/harness/Cargo.toml -p tikv-jemallocator
    deps="$out/$triple/release/deps"
    lib=("$deps"/libtikv_jemallocator-*.rlib)
    test "${#lib[@]}" = 1
    for units in 6 5; do
        mkdir -p "$out/value$units"
        rustc +1.95.0 --target "$triple" --edition=2024 --crate-name testmaps \
            -Copt-level=3 -Coverflow-checks=y -Ccodegen-units="$units" -Csymbol-mangling-version=v0 \
            -Clto=thin -Csave-temps -Cllvm-args=-import-instr-limit=65 -L "dependency=$deps" \
            --extern "tikv_jemallocator=${lib[0]}" "$d/value.rs" --out-dir "$out/value$units"
    done
done
