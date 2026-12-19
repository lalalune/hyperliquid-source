#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
root=research/work-items/RE-001-node115-foundation-json
out=$1
mkdir "$out"
for unit in mempool delayed; do
    lib=$unit
    if [[ $unit == delayed ]]; then lib=delayed-action; fi
    bash "$root-$lib-rows/build.sh" "$out/$unit"
    bash "$root-book-pairs/$unit/build.sh" "$out/v$unit" "$out/$unit"
done
d=$out/mempool/x86_64-unknown-linux-gnu/release/deps
for n in 16 2; do
    mkdir "$out/maps$n"
    rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0 \
        -Clinker=true -Clto=thin -Csave-temps -Ccodegen-units=$n \
        -L dependency="$d" -L dependency="$out/mempool/release/deps" \
        --extern tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib) \
        --extern serde_json=$(echo "$d"/libserde_json-*.rlib) \
        "$p/maps.rs" --out-dir "$out/maps$n"
done
