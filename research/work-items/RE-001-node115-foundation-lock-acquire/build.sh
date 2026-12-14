#!/usr/bin/env bash
set -eu
out=$1
d=$2
mkdir -p "$out"
printf '%s\n' 'fn main() { rate::retain_vec(); rate::retain(); }' > "$out/driver.rs"
flags=(--edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes
   -C save-temps --out-dir "$out" -L "dependency=$d")
rustc +1.95.0 --crate-name rate --crate-type rlib "${flags[@]}" -C embed-bitcode=yes -C relocation-model=pic \
   --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" \
   --extern "rustc_hash=$(echo "$d"/librustc_hash-*.rlib)" \
   --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" \
   research/work-items/RE-001-node115-foundation-lock-acquire/lib.rs
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin --extern "rate=$out/librate.rlib" "$out/driver.rs"
