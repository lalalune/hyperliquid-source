#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
cargo +1.95.0 build --offline --locked --release -j5 --target-dir "$d/maps" \
    --manifest-path research/work-items/RE-010-i3924-json-struct-variant-fields/harness/Cargo.toml
RUSTFLAGS="--remap-path-prefix=$PWD=." cargo +1.95.0 build --offline --locked --release -j5 --target-dir "$d/dates" \
    --manifest-path src/node115-alt-trading-action-serialize/Cargo.toml
deps=$d/maps/release/deps
dates=$d/dates/release/deps
for mode in rows default_limit missing; do
    out=$d/$mode
    mkdir "$out"
    limit=(-C llvm-args=-import-instr-limit=55)
    if [[ "$mode" == default_limit ]]; then limit=(); fi
    flags=("--remap-path-prefix=$p=reader" "${limit[@]}" --edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps" -L dependency="$dates")
    rustc +1.95.0 "${flags[@]}" --cfg "$mode" -C codegen-units=7 --crate-type=rlib \
        --extern chrono=$(echo "$dates"/libchrono-*.rlib) "$p/rows.rs"
    rustc +1.95.0 "${flags[@]}" -C codegen-units=5 -C lto=thin --crate-type=staticlib \
        --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" \
        research/work-items/RE-012-info-margin-rows-115/top.rs
    (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
(cd "$d" && sha256sum {rows,default_limit,missing}/top.*.o >rows.sha256)
