#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=${1:?supply an unused directory under work}
test ! -e "$out"
export CARGO_TARGET_DIR="$out/target"
cargo +1.95.0 build --offline --locked --release -j2 --manifest-path src/node115-base/Cargo.toml
d=$CARGO_TARGET_DIR/release
for mode in signed unsigned; do
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 \
        -Clto=off --cfg "${mode}_values" --emit=obj --extern "node115_base=$d/libnode115_base.rlib" \
        -L "dependency=$d/deps" -o "$out/$mode.o" "$p/probe.rs"
    rustc +1.95.0 --edition=2024 --test --cfg "${mode}_values" \
        --extern "node115_base=$d/libnode115_base.rlib" -L "dependency=$d/deps" \
        -o "$out/$mode-tests" "$p/probe.rs"
    "$out/$mode-tests" --test-threads=1
done

# Rebuild the same source with ThinLTO. Keep both results, including size misses.
export CARGO_TARGET_DIR="$out/thin"
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --offline --locked --release -j2 \
    --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 build --offline --locked --release -j2 \
    --manifest-path "$p/../RE-001-node115-foundation-l1map-exchange/Cargo.toml"
d=$CARGO_TARGET_DIR/release/deps
base=("$d"/libnode115_base-*.rlib)
alloc=("$d"/libtikv_jemallocator-*.rlib)
test "${#base[@]}" = 1 && test "${#alloc[@]}" = 1 || exit 1
for mode in signed unsigned; do
    mkdir "$out/$mode"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 \
        -Crelocation-model=pie -Clto=thin -Csave-temps --cfg thin --cfg "${mode}_values" \
        --out-dir "$out/$mode" --extern "node115_base=${base[0]}" \
        --extern "tikv_jemallocator=${alloc[0]}" -L "dependency=$d" "$p/probe.rs"
done
