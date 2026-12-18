#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-info-exchange-status-115
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
cargo +1.95.0 build --offline --locked --release -j5 --target-dir "$d/maps" \
    --manifest-path research/work-items/RE-010-i3924-json-struct-variant-fields/harness/Cargo.toml
RUSTFLAGS="--remap-path-prefix=$PWD=." cargo +1.95.0 build --offline --locked --release -j5 --target-dir "$d/dates" \
    --manifest-path src/node115-alt-trading-action-serialize/Cargo.toml
deps=$d/maps/release/deps
dates=$d/dates/release/deps
for mode in rows inclusive zoned; do
    out=$d/$mode
    mkdir "$out"
    flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps" -L dependency="$dates")
    rustc +1.95.0 "${flags[@]}" --cfg "$mode" -C codegen-units=16 --crate-type=rlib \
        --extern chrono=$(echo "$dates"/libchrono-*.rlib) "$p/rows.rs"
    rustc +1.95.0 "${flags[@]}" -C codegen-units=5 -C lto=thin --crate-type=staticlib \
        --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" \
        research/work-items/RE-012-info-margin-rows-115/top.rs
    (cd "$out" && ar x libtop.a $(ar t libtop.a | grep -E '^top\.(rows|chrono)'))
done
(cd "$d" && sha256sum {rows,inclusive,zoned}/top.*.o >rows.sha256)
