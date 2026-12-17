#!/usr/bin/env bash
set -eu
out=$1
d=$2
h=$3
mkdir -p "$out"
cp "$(dirname "$0")/support.rs" "$out/"
cp src/node115-base/src/cadence.rs "$out/"
sed '1s@^//!@//@;s/std::collections::HashMap/rustc_hash::FxHashMap as HashMap/' \
    src/node115-base/src/repeat_throttle.rs > "$out/body.rs"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=16
       --remap-path-prefix "$out=repeat" -L "dependency=$d" -L "dependency=$h")
deps=(--extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)"
      --extern "chrono=$(echo "$h"/libchrono-*.rlib)"
      --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)")
rustc +1.95.0 --crate-name support "${flags[@]}" "${deps[@]}" --out-dir "$out" \
    --crate-type rlib -C embed-bitcode=yes "$out/support.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" --out-dir "$out" -C lto=thin -C save-temps \
    --extern "support=$out/libsupport.rlib" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$(dirname "$0")/driver.rs"
rustc +1.95.0 --crate-name checks "${flags[@]}" "${deps[@]}" --test "$out/support.rs" -o "$out/checks"
"$out/checks" repeat_throttle:: --test-threads=1
