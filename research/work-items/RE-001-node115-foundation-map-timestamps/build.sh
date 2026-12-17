#!/usr/bin/env bash
set -eu
packet=$(dirname "$0")
d=$1
out=$2
mkdir -p "$out"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes --out-dir "$out" -L "dependency=$d")
deps=(--extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)"
      --extern "chrono=$(echo "$d"/libchrono-*.rlib)"
      --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)")
rustc +1.95.0 --crate-name temporal --crate-type lib "${flags[@]}" "${deps[@]}" \
    -C relocation-model=pie -C codegen-units=1 --emit=obj "$packet/helpers.rs"
rustc +1.95.0 --crate-name temporal --crate-type rlib "${flags[@]}" "${deps[@]}" \
    -C relocation-model=pic -C codegen-units=16 -C embed-bitcode=yes "$packet/helpers.rs"
echo 'fn main(){ temporal::retain() }' > "$out/driver.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C codegen-units=16 -C save-temps -C lto=thin \
    --extern "temporal=$out/libtemporal.rlib" "$out/driver.rs"
