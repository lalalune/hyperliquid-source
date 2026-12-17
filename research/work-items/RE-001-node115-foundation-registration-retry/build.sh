#!/usr/bin/env bash
set -eu
p=research/work-items/RE-001-node115-foundation-registration-retry
out=$1
d=$2
mkdir -p "$out"
flags=(--remap-path-prefix "$out=retry" --edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16
       -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$out"
       --extern "chrono=$(echo "$d"/libchrono-*.rlib)" --cfg split)
lib=(--crate-type rlib -C embed-bitcode=yes -C relocation-model=pic)
rustc +1.95.0 --crate-name clock "${flags[@]}" "${lib[@]}" "$p/clock.rs"
rustc +1.95.0 --crate-name generator "${flags[@]}" "${lib[@]}" \
    --extern "clock=$out/libclock.rlib" --extern "rand=$(echo "$d"/librand-*.rlib)" "$p/generator.rs"
rustc +1.95.0 --crate-name external "${flags[@]}" "${lib[@]}" \
    --extern "generator=$out/libgenerator.rlib" "$p/suffix.rs"
rustc +1.95.0 --crate-name park "${flags[@]}" -C lto=thin -C relocation-model=pie \
    --extern "external=$out/libexternal.rlib" \
    --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/main.rs"
