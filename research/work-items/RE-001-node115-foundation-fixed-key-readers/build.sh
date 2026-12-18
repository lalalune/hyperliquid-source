#!/bin/bash
set -eu
o=$PWD/work/$1
mkdir "$o"
triple=x86_64-unknown-linux-gnu
deps="$PWD/work/$2/$triple/release/deps"
args=()
for krate in primitive_types serde rmp_serde tikv_jemallocator;do
    files=("$deps"/lib"${krate}"-*.rlib)
    [[ ${#files[@]} == 1 && -f ${files[0]} ]]
    args+=(--extern "$krate=${files[0]}")
done
rustc +1.95.0 --edition=2021 --target "$triple" --crate-name proposal_key -C opt-level=3 \
    -C overflow-checks=yes -C codegen-units=16 -C lto=thin -C save-temps \
    -C symbol-mangling-version=v0 -C linker=true -Ldependency="$deps" -Ldependency="$PWD/work/$2/release/deps" "${args[@]}" \
    --out-dir "$o" "$(dirname "$0")/probe.rs"
