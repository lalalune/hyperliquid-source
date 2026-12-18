#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-info-market-ntls-115
lock=research/work-items/RE-010-i3924-json-struct-variant-fields/harness/Cargo.toml
top=research/work-items/RE-012-info-margin-rows-115/top.rs
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
mkdir "$d"
cargo +1.95.0 build --locked --offline --release -j5 --manifest-path "$lock" --target-dir "$d"
deps=$d/release/deps
for mode in rows changed; do
 out=$d/$mode
 mkdir "$out"
 src=$p/rows.rs
 if [[ "$mode" == changed ]]; then
   sed 's/30_000_000_000_000/30_000_000_000_001/;s/500_000_000_000/500_000_000_001/;s/1e6/1e5/' "$src" > "$out/rows.rs"
   src=$out/rows.rs
 fi
 flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps")
 rustc +1.95.0 "${flags[@]}" --remap-path-prefix="$out=variant" -C codegen-units=16 --crate-type=rlib "$src"
 rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" "$top"
 (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
(cd "$d" && sha256sum {rows,changed}/top.rows*.o >ntls.sha256)
