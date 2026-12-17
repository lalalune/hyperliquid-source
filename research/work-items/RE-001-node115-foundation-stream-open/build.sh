#!/usr/bin/env bash
set -eu
out=$1
d=$2
mkdir -p "$out"
sed 's/^static PERIOD:/pub static PERIOD:/' src/node115-base/src/cadence.rs > "$out/lib.rs"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=1
       -C save-temps --out-dir "$out" -L "dependency=$d"
       --extern "chrono=$(echo "$d"/libchrono-*.rlib)")
rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" \
    -C embed-bitcode=yes "$out/lib.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
    --extern "rate=$out/librate.rlib" \
    --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
    "$(dirname "$0")/main.rs"
