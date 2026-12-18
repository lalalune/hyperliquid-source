#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-info-raw-tuple-115
lock=research/work-items/RE-002-node115-dep-vendored-crates-axum-core-proof/Cargo.toml
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
cargo +1.95.0 build --offline --locked --release --manifest-path "$lock" -j5 --target-dir "$d"
deps=$d/release/deps
for mode in rows append; do
    out=$d/$mode
    mkdir "$out"
    flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps")
    rustc +1.95.0 "${flags[@]}" --cfg "$mode" -C codegen-units=2 --crate-type=rlib \
        --extern http=$(echo "$deps"/libhttp-*.rlib) --extern bytes=$(echo "$deps"/libbytes-*.rlib) \
        --extern axum_core=$(echo "$deps"/libaxum_core-*.rlib) "$p/rows.rs"
    rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin \
        --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" \
        research/work-items/RE-012-info-margin-rows-115/top.rs
    (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
(cd "$d" && sha256sum {rows,append}/top.rows*.o >rows.sha256)
