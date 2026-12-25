#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh output under work}
cache=${2:?allocator cache under work}
[[ "$d" == work/* && "$cache" == work/* && ! -e "$d" ]]
mkdir -p "$d"
cp "$p/rows.rs" research/work-items/RE-006-i3915-perp-rows/row.rs "$d/"
cargo +1.95.0 build -j1 --offline --locked --release -p tikv-jemallocator \
    --manifest-path research/work-items/RE-015-node115-info-api-identity-batch-10/harness/Cargo.toml \
    --target-dir "$cache"
deps=$cache/release/deps
for units in 2 3; do
    out=$d/$units
    mkdir "$out"
    rustc +1.95.0 -O -Coverflow-checks=yes --edition=2024 --crate-type staticlib \
        -Ccodegen-units="$units" -Clto=thin -L dependency="$deps" \
        --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) \
        --out-dir "$out" --crate-name rows "$d/rows.rs"
    (cd "$out" && ar x librows.a $(ar t librows.a | grep '^rows\.rows') && sha256sum rows.rows*.o)
done
