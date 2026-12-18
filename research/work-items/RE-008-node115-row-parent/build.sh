#!/usr/bin/env bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
harness=research/work-items/RE-008-node115-consensus-links-drop-bytes
base=research/work-items/RE-008-node115-consensus-nested-future-drop-bytes
cache=$PWD/work/link-deps
cargo +1.95.0 build --release --locked --offline --manifest-path "$harness/Cargo.toml" -j 4 --target-dir "$cache"
deps=$cache/release/deps
jem=("$deps"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
tmp=$(mktemp -d "$PWD/work/row-parent.XXXXXXXX")
# Reuse the MIT Wv model without its crate-wide allocator. Place it downstream.
sed '/^#\[global_allocator\]/,$d' "$base/up/src/lib.rs" >"$tmp/up.rs"
sed '/^    V1,/d' "$packet/model.rs" >"$tmp/binary.rs"
for build in first second binary single; do
    out=$tmp/$build
    mkdir "$out"
    cgu=2
    src=$packet/model.rs
    if [[ $build == single ]]; then cgu=1; fi
    if [[ $build == binary ]]; then src=$tmp/binary.rs; fi
    common=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie
            -Clto=thin -Ccodegen-units="$cgu" --extern "tikv_jemallocator=$jem" -Ldependency="$deps"
            --out-dir "$out" -Adead_code -Aunused_imports)
    "${common[@]}" --crate-type rlib --crate-name up "$tmp/up.rs"
    "${common[@]}" --crate-name=rowtest --emit=obj -Csave-temps --extern "up=$out/libup.rlib" "$src"
done
for build in first second wide; do
    limit=5
    if [[ $build == wide ]]; then limit=10; fi
    rustc +1.95.0 --crate-name driver --edition=2024 -Adead_code -Copt-level=3 -Coverflow-checks=yes \
        -Clto=thin -Ccodegen-units=2 -Cllvm-args=-import-instr-limit="$limit" -Csave-temps --emit=obj \
        --out-dir "$tmp/$build" -Ldependency="$deps" --extern "tikv_jemallocator=$jem" research/work-items/RE-008-node115-row-parent/driver.rs
done
python3 -B "$packet/compare.py" "$tmp"
