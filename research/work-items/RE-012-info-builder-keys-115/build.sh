#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-info-builder-keys-115
lock=research/work-items/RE-010-i3924-json-struct-variant-fields/harness/Cargo.toml
top=research/work-items/RE-012-info-margin-rows-115/top.rs
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
export RUSTFLAGS="--remap-path-prefix=$PWD/src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0=$vendor/indexmap --remap-path-prefix=$PWD/src/node115-risk-spot-hold-reserve/vendor=$vendor"
cargo +1.95.0 build --locked --offline --release -j5 --manifest-path "$lock" --target-dir "$d"
deps=$d/release/deps
for variant in rows direct;do
 out=$d/$variant
 mkdir "$out"
 src=$p/rows.rs
 if [[ "$variant" = direct ]];then
   sed 's/\.map(|(k, _)| k)/.map(|(k, _)| *k)/; /\.copied()/d' "$src" > "$out/rows.rs"
   src=$out/rows.rs
   grep -Fq 'map(|(k, _)| *k)' "$src"
 fi
 flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps")
 rustc +1.95.0 "${flags[@]}" --remap-path-prefix="$out=variant" -C codegen-units=16 --crate-type=rlib --extern indexmap=$(echo "$deps"/libindexmap-*.rlib) "$src"
 rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" "$top"
 (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
sed 's/h.write(\&self.0);/self.0.hash(h);/' "$p/lookup.rs" > "$d/array.rs"
grep -Fq 'self.0.hash(h);' "$d/array.rs"
for src in "$p/lookup.rs" "$d/array.rs"; do
 rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes --crate-type=lib --emit=obj \
    -L dependency="$deps" --extern indexmap=$(echo "$deps"/libindexmap-*.rlib) \
    --remap-path-prefix="$d=variant" --out-dir "$d" "$src"
done
(cd "$d" && sha256sum {rows,direct}/top.rows*.o lookup.o array.o >keys.sha256)
