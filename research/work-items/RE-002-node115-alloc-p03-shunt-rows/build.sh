#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-002-node115-alloc-p03-shunt-rows
lock=research/work-items/RE-010-i3924-json-struct-variant-fields/harness/Cargo.toml
top=research/work-items/RE-012-info-margin-rows-115/top.rs
d=${1:?fresh work directory}
[[ ! -e "$d" ]]
mkdir "$d"
cargo +1.95.0 build --locked --offline --release -j5 --manifest-path "$lock" --target-dir "$d"
deps=$d/release/deps
for mode in rows changed; do
 out=$d/$mode
 mkdir "$out"
 src=$p/rows.rs
 if [[ "$mode" == changed ]]; then
   sed 's/Vec<(String, L1Map<String, String>)>/Vec<(String, L1Map<String, u64>)>/; s/L1Map::Ring(q)/L1Map::Ring(q.into_iter().map(|(a, _)| (a, 0)).collect())/' "$src" > "$out/rows.rs"
   src=$out/rows.rs
 fi
 flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps")
 rustc +1.95.0 "${flags[@]}" --remap-path-prefix="$out=variant" -C codegen-units=16 --crate-type=rlib "$src"
 rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" "$top"
 (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
(cd "$d" && sha256sum {rows,changed}/top.rows*.o >shunt.sha256)
