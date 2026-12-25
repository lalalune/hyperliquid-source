#!/usr/bin/env bash
# Exercise the independent crate probes with their normal Rust test allocator.
set -euo pipefail
export RUSTUP_TOOLCHAIN=1.95.0 RAYON_NUM_THREADS=1
out=${1:?rebuild directory}
t=$out/t/release/deps
b=$out/b3/release/deps
common=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --test -L dependency="$t"
        --extern "rayon=$(echo "$t"/librayon-*.rlib)"
        --extern "node115_abci=$(echo "$t"/libnode115_abci-*.rlib)")
for lane in slot account contract; do
    rustc "${common[@]}" --cfg "$lane" --extern "record=$out/librecord.rlib" \
        "$out/rayon/batch.rs" -o "$out/rayon-$lane-test"
    "$out/rayon-$lane-test" --test-threads=1
    rustc "${common[@]}" --cfg "$lane" -L dependency="$b" --extern "blake3=$(echo "$b"/libblake3-*.rlib)" \
        "$out/consumer/batch.rs" -o "$out/consumer-$lane-test"
    "$out/consumer-$lane-test" --test-threads=1
done
