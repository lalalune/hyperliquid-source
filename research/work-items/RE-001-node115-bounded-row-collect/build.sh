#!/bin/bash
set -eu
p=$(dirname "$0")
out=$1
base=research/work-items/RE-001-node115-reth-genesis-drop
cargo +1.95.0 build --manifest-path "$base/Cargo.toml" --target-dir "$out" --release --locked --offline -j2 --config 'profile.release.lto="thin"'
d=$out/release/deps
# Reuse the repository's error-layout stand-in. Tag 344 owns no storage
# on the captured drop path, so give it a unit variant.
sed -n '/^#\[repr(u16)\]/,/^}/p' "$p/../RE-010-node115-asset-key-try-fold/keys.rs" |
    sed 's/    V344(Vec<String>) = 344,/    TooLong = 344,/' >"$out/error.rs"
for kind in exact control; do
    mkdir -p "$out/$kind"
    cp "$out/error.rs" "$out/$kind/error.rs"
    if [ "$kind" = exact ]; then
        cp "$p/rows.rs" "$out/$kind/rows.rs"
    else
        sed 's/r.count > LIMIT/r.count >= LIMIT/' "$p/rows.rs" >"$out/$kind/rows.rs"
    fi
    rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=16 \
        -Csave-temps -Clto=thin -Clinker=true --out-dir "$out/$kind" -L "dependency=$d" \
        --extern tikv_jemallocator="$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/$kind/rows.rs"
done
