#!/bin/bash
set -euo pipefail
build=${1:?directory built by build.sh}
out=${2:?fresh output directory}
target=x86_64-unknown-linux-gnu
d="$build/deps/$target/release/deps"
lib=("$d"/libtikv_jemallocator-*.rlib)
test "${#lib[@]}" = 1
crate=node115_alt_trading_action_deserialize
mkdir "$out"
for n in 1 2; do
    mkdir "$out/n$n"
    rustc +1.95.0 --edition=2021 --target "$target" --remap-path-prefix="$PWD=." \
        -Ldependency="$d" -Ldependency="$build/deps/release/deps" -Copt-level=3 -Coverflow-checks=on \
        --out-dir "$out/n$n" -Ccodegen-units="$n" --extern "$crate=$build/lib$crate.rlib" \
        --extern "tikv_jemallocator=${lib[0]}" -Clto=thin -Csave-temps -Cllvm-args=-threads=3 \
        --crate-name drop83 "$(dirname "$0")/sets.rs"
done
