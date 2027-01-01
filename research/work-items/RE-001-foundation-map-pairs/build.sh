#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
d=research/work-items/RE-001-foundation-map-pairs
triple=x86_64-unknown-linux-gnu
export CARGO_BUILD_JOBS=4 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for out in "$1" "$2"; do
    CARGO_TARGET_DIR="$PWD/$out" cargo +1.95.0 build --release --locked --offline --target "$triple" \
        --manifest-path research/work-items/RE-008-alt-vote-trackers/harness/Cargo.toml -p tikv-jemallocator
    deps="$out/$triple/release/deps"
    lib=("$deps"/libtikv_jemallocator-*.rlib)
    test "${#lib[@]}" = 1
    for threshold in 5 6; do
        rustc +1.95.0 --target "$triple" --edition=2024 --crate-name testmaps --crate-type=lib \
            -Copt-level=3 -Coverflow-checks=y -Ccodegen-units=1 -Csymbol-mangling-version=v0 \
            -Cllvm-args="-rotation-max-header-size=$threshold" --emit=obj -L "dependency=$deps" \
            --extern "tikv_jemallocator=${lib[0]}" "$d/pairs.rs" -o "$out/pairs$threshold.o"
    done
    mkdir -p "$out/trees"
    rustc +1.95.0 --target "$triple" --edition=2024 --crate-name testmaps --cfg trees \
        -Copt-level=3 -Coverflow-checks=y -Ccodegen-units=2 -Csymbol-mangling-version=v0 \
        -Clto=thin -Csave-temps -L "dependency=$deps" --extern "tikv_jemallocator=${lib[0]}" \
        "$d/pairs.rs" --out-dir "$out/trees"
done
