#!/usr/bin/env bash
set -euo pipefail
[[ $1 == work/* && ! -e $1 ]]
p=research/work-items/RE-001-node115-foundation-map-helpers
bu=research/work-items/RE-001-node115-foundation-map-bulk
packet=research/work-items/RE-001-node115-foundation-map-lookup
export CARGO_TARGET_DIR="$PWD/$1/deps" CARGO_NET_OFFLINE=true
cargo +1.95.0 rustc -j2 --bin map-probe --manifest-path "$p/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
d=$CARGO_TARGET_DIR/release/deps
out=$1/lookup
mkdir -p "$out"
rustc +1.95.0 --crate-name demote --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=16 -C lto=thin -C save-temps --out-dir "$out" \
        -L "dependency=$d" --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/roots.rs"
bash "$bu/build.sh" "$d" "$1/bulk"
