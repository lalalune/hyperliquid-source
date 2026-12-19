#!/bin/bash
set -euo pipefail
packet=$(dirname "$0")
base=research/work-items/RE-010-node115-asset-key-try-fold
tmp=$(mktemp -d work/perp-asset-fold.XXXXXXXX)
echo "$tmp"
for side in first second; do
    dir="$tmp/$side"
    mkdir -p "$dir"
    cargo +1.95.0 build -j5 --locked --release --offline -p probe \
        --manifest-path research/work-items/RE-010-node115-end-block-caller/harness/Cargo.toml \
        --target-dir "$dir" >"$dir/build.log" 2>&1
    deps="$dir/release/deps"
    libs=("$deps"/libtikv_jemallocator-*.rlib)
    test "${#libs[@]}" = 1
    sed -n '3,/^pub struct Ex {/p' "$base/keys.rs" >"$dir/probe.rs"
    cat "$packet/probe.rs" >>"$dir/probe.rs"
    rustc +1.95.0 --crate-type bin --edition 2021 --emit=obj -Copt-level=3 \
        -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Csave-temps \
        --crate-name probe --out-dir "$dir" -L dependency="$deps" \
        --extern tikv_jemallocator="${libs[0]}" "$dir/probe.rs"
done
