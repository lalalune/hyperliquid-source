#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
cargo +1.95.0 build --offline --locked --release -j5 --target-dir "$d/maps" \
    --manifest-path research/work-items/RE-010-i3924-json-struct-variant-fields/harness/Cargo.toml
deps=$d/maps/release/deps
rustc +1.95.0 -O -C overflow-checks=yes --edition=2021 --crate-name support --crate-type rlib research/work-items/RE-007-node115-dex-registry-limits/probe/support/src/lib.rs --out-dir "$d"
for mode in rows cap index; do
    out=$d/$mode
    mkdir "$out"
    flags=("--remap-path-prefix=$p=l1/src/dex_registry" --edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps" -L dependency="$d" --extern support="$d/libsupport.rlib")
    rustc +1.95.0 "${flags[@]}" --cfg "$mode" -C codegen-units=8 --crate-type=rlib "$p/rows.rs"
    rustc +1.95.0 "${flags[@]}" -C codegen-units=5 -C lto=thin --crate-type=staticlib \
        --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" \
        research/work-items/RE-012-info-margin-rows-115/top.rs
    (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
(cd "$d" && sha256sum {rows,cap,index}/top.rows*.o >rows.sha256)
