#!/usr/bin/env bash
set -eu
# Use the two preceding packets' locked family_b and specialized serde_json builds.
tr=x86_64-unknown-linux-gnu
base=$1/target
json=$2
j=$3/$tr/release/deps
out=$4
mkdir "$out"
deps=$base/$tr/release/deps
one(){ test "$#" = 1 && test -f "$1" && printf '%s' "$1"; }
for mode in field both; do
    mkdir "$out/$mode"
    main=$out/$mode/main.rs
    sed '/^fn main() {/a\    std::hint::black_box(<serde_json::Error as serde_core::de::Error>::unknown_field as *const ());' "$json/main.rs" >"$main"
    if [ "$mode" = both ]; then
        sed -i '/^fn main() {/a\    std::hint::black_box(<serde_json::Error as serde_core::de::Error>::unknown_variant as *const ());' "$main"
    fi
    rustc +1.95.0 --target "$tr" --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
        -L dependency="$deps" -L dependency="$base/release/deps" -L dependency="$json" -L dependency="$j" \
        --crate-name fees -Csave-temps -Ccodegen-units=10 -Clto=thin -Cllvm-args=-threads=4 \
        --extern tikv_jemallocator="$(one "$j"/libtikv_jemallocator-*.rlib)" \
        --extern serde_core="$(one "$deps"/libserde_core-*.rlib)" \
        --extern family_b="$(one "$deps"/libfamily_b-*.rlib)" \
        --extern serde_json="$json/libserde_json.rlib" --out-dir "$out/$mode" "$main"
done
