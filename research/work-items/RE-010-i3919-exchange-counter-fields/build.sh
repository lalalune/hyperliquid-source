#!/usr/bin/env bash
set -euo pipefail
# Supply one of the clean build directories made by the Locus writer packet.
prev=research/work-items/RE-010-i3919-exchange-locus-sinks
p=$(dirname "$0")
out="$1/counters"
mkdir "$out"
cat "$prev/locus.rs" "$p/group.rs" "$p/counters.rs" >"$out/locus.rs"
deps="$1/release/deps"
args=(--edition=2021 -O -Coverflow-checks=yes -L "dependency=$deps"
      -L "dependency=$1/stamp" -L "dependency=$1/borrow"
      --extern "serde=$(echo "$deps"/libserde-*.rlib)" --extern "rmp_serde=$1/borrow/librmp_serde.rlib")
rustc +1.95.0 "${args[@]}" --out-dir "$out" -Cembed-bitcode=yes --crate-type=rlib \
    --extern "chrono=$1/stamp/libchrono.rlib" "$out/locus.rs"
rustc +1.95.0 "${args[@]}" --out-dir "$out" -Ccodegen-units=8 -Csave-temps -Clto=thin -Clinker=true \
    --extern "locus=$out/liblocus.rlib" "$p/borrow.rs"

# Isolate the first-party outer writer and keep the final Stamp field call.
for variant in record transparent scalar; do
    root="$1/$variant"
    mkdir "$root"
    if [[ $variant = transparent ]]; then
        sed '/^pub struct Count/i\#[serde(transparent)]' "$p/counter.rs" >"$root/counter.rs"
    elif [[ $variant = scalar ]]; then
        echo "pub type Count = u64;" >"$root/counter.rs"
    else
        cp "$p/counter.rs" "$root/counter.rs"
    fi
    cat "$prev/locus.rs" "$p/group.rs" "$p/record.rs" >"$root/locus.rs"
    rustc +1.95.0 "${args[@]}" --out-dir "$root" -Cembed-bitcode=yes --crate-type=rlib "$root/counter.rs"
    rustc +1.95.0 "${args[@]}" --out-dir "$root" -Cembed-bitcode=yes --crate-type=rlib \
        --extern "counter=$root/libcounter.rlib" --extern "chrono=$1/stamp/libchrono.rlib" "$root/locus.rs"
    rustc +1.95.0 "${args[@]}" --out-dir "$root" -L "dependency=$root" \
        -Ccodegen-units=2 -Csave-temps -Clto=thin -Clinker=true --crate-name borrow \
        --extern "locus=$root/liblocus.rlib" "$p/outer.rs"
done
