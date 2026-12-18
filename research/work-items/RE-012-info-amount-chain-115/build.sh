#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-info-amount-chain-115
d=${1:?fresh directory under work}
[[ "$d" = work/* && ! -e "$d" ]]
cargo +1.95.0 build --offline --release --locked -j5 --manifest-path src/node115-risk-question-entry/Cargo.toml --target-dir "$d"
deps=$d/release/deps
for mode in rows short precision; do
    out=$d/$mode
    mkdir "$out"
    src=$p/amount.rs
    case "$mode" in
        short) sed 's/(text.len() == 1 || !text.ends_with(".0"))/!text.ends_with(".0")/' "$src" >"$out/amount.rs"; src=$out/amount.rs ;;
        precision) sed 's/value:.10/value:.9/' "$src" >"$out/amount.rs"; src=$out/amount.rs ;;
    esac
    flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps" -L dependency="$out")
    rustc +1.95.0 "${flags[@]}" -C codegen-units=16 --crate-type=rlib "$src"
    rustc +1.95.0 "${flags[@]}" -C codegen-units=16 --crate-type=rlib --extern amount="$out/libamount.rlib" \
        --extern serde=$(echo "$deps"/libserde-*.rlib) --extern serde_json=$(echo "$deps"/libserde_json-*.rlib) "$p/ser.rs"
    rustc +1.95.0 "${flags[@]}" -C codegen-units=4 -C lto=thin --crate-type=staticlib \
        --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern ser="$out/libser.rlib" "$p/top.rs"
    (cd "$out" && ar x libtop.a $(ar t libtop.a | grep -E '^top\.(ser\.|amount\.|serde_json-)'))
done
(cd "$d" && sha256sum {rows,short,precision}/top.*.o >amount.sha256 && wc -l amount.sha256 && sha256sum amount.sha256)
