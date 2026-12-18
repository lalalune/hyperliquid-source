#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
lock=research/work-items/RE-010-i3924-json-struct-variant-fields/harness/Cargo.toml
top=research/work-items/RE-012-info-margin-rows-115/top.rs
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
export RUSTFLAGS="--remap-path-prefix=$PWD/src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0=$vendor/indexmap --remap-path-prefix=$PWD/src/node115-risk-spot-hold-reserve/vendor=$vendor"
cargo +1.95.0 build --locked --offline --release -j5 --manifest-path "$lock" --target-dir "$d"
deps=$d/release/deps
for variant in rows wide;do
 out=$d/$variant
 mkdir "$out"
 src=$p/rows.rs
 flags=(--cfg "$variant" --edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps")
 rustc +1.95.0 "${flags[@]}" --remap-path-prefix="$out=variant" -C codegen-units=16 --crate-type=rlib --extern indexmap=$(echo "$deps"/libindexmap-*.rlib) "$src"
 rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" "$top"
 (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
(cd "$d" && sha256sum {rows,wide}/top.rows*.o >filter.sha256)
