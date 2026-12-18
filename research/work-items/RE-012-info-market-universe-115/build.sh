#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-info-market-universe-115
top=research/work-items/RE-012-info-margin-rows-115/top.rs
lock=research/work-items/RE-012-info-query-cleanup-115/Cargo.toml
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
cargo +1.95.0 build --offline --locked --release -j5 --manifest-path "$lock" --target-dir "$d"
deps=$d/release/deps
for mode in rows fallback; do
 out=$d/$mode
 mkdir -p "$out"
 src=$p/rows.rs
 if [[ "$mode" = fallback ]]; then
  sed 's/NonZeroU8::new(3)/NonZeroU8::new(4)/' "$src" >"$out/rows.rs"
  src=$out/rows.rs
 fi
 flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out")
 rustc +1.95.0 "${flags[@]}" --remap-path-prefix="$out=variant" -A dead_code -C codegen-units=16 --crate-type=rlib "$src"
 rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" -L dependency="$deps" "$top"
 (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
(cd "$d" && sha256sum {rows,fallback}/top.rows*.o >market.sha256 && wc -l market.sha256 && sha256sum market.sha256)
