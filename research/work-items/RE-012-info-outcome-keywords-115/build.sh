#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-info-outcome-keywords-115
d=${1:?fresh directory under work}
[[ "$d" = work/* && ! -e "$d" ]]
cargo +1.95.0 build --offline --release --locked -j5 --manifest-path src/node115-risk-question-entry/Cargo.toml --target-dir "$d"
deps=$d/release/deps
for mode in normal no_hint; do
    out=$d/$mode
    mkdir "$out"
    flags=(--edition=2021 -O -C overflow-checks=yes --cfg "$mode" --out-dir "$out" -L dependency="$deps")
    rustc +1.95.0 "${flags[@]}" -C codegen-units=16 --crate-type=rlib \
        --extern serde=$(echo "$deps"/libserde-*.rlib) --extern serde_json=$(echo "$deps"/libserde_json-*.rlib) "$p/ser.rs"
    rustc +1.95.0 "${flags[@]}" -C codegen-units=4 -C lto=thin --crate-type=staticlib \
        --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern ser="$out/libser.rlib" research/work-items/RE-012-info-array-writers-115/top.rs
    (cd "$out" && ar x libtop.a $(ar t libtop.a | grep -E '^top\.(ser\.|serde_json-)'))
done
(cd "$d" && sha256sum {normal,no_hint}/top.*.o >keywords.sha256 && wc -l keywords.sha256 && sha256sum keywords.sha256)
