#!/usr/bin/env bash
set -euo pipefail
[[ $1 == work/* && ! -e $1 ]]
p=research/work-items/RE-001-node115-foundation-map-helpers
export CARGO_TARGET_DIR="$PWD/$1/deps" CARGO_NET_OFFLINE=true
cargo +1.95.0 rustc -j2 --bin map-probe --manifest-path "$p/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
d=$CARGO_TARGET_DIR/release/deps
out=$1
for pair in 'demotion demote' 'removal erase';do
    read -r kind name <<< "$pair"
    packet=research/work-items/RE-001-node115-foundation-map-$kind
    dir=$out/$kind
    mkdir -p "$dir"
    rustc +1.95.0 --crate-name "$name" --edition=2024 -C opt-level=3 -C overflow-checks=yes \
        -C relocation-model=pie -C codegen-units=16 -C lto=thin -C save-temps --out-dir "$dir" \
        -L "dependency=$d" --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" \
        --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$packet/roots.rs"
done
packet=research/work-items/RE-001-node115-foundation-map-wide
bash "$packet/build.sh" "$d" "$out/wide"
