#!/usr/bin/env bash
set -eu
p=research/work-items/RE-007-node115-i3916-pair-a
out=$1
mkdir -p "$out"
export TMPDIR=$PWD/$out
r=(rustc +1.95.0 -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes)
lib=(--crate-type=rlib --out-dir "$out")
v=src/node115-risk-spot-hold-release/vendor
hb=src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2
# Keep compiler Locations reproducible across checkouts.
vendor=/home/ubuntu/hl/code_Mainnet/z_vendor
"${r[@]}" "${lib[@]}" --edition=2015 --crate-name equivalent "$v/equivalent-1.0.2/src/lib.rs"
"${r[@]}" "${lib[@]}" --edition=2021 --crate-name hashbrown "$hb/src/lib.rs" \
  --remap-path-prefix="$hb=$vendor/hashbrown-0.15.2"
"${r[@]}" "${lib[@]}" --edition=2021 --crate-name indexmap "$v/indexmap-2.10.0/src/lib.rs" \
  --cfg 'feature="std"' --cfg 'feature="default"' --remap-path-prefix="$v/indexmap-2.10.0=$vendor/indexmap" \
  --extern "equivalent=$out/libequivalent.rlib" --extern "hashbrown=$out/libhashbrown.rlib"
"${r[@]}" "${lib[@]}" src/node115-risk-spot-price-route/ext.rs
args=(--edition=2021 -L "dependency=$out" --extern "indexmap=$out/libindexmap.rlib" \
  --extern "ext=$out/libext.rlib" --remap-path-prefix="$p/../RE-004-i3908-b19-wire-asset-and-scaled-product/harness/=")
"${r[@]}" "${args[@]}" "$p/route.rs" --emit=obj -o "$out/route.o"
if [[ ${2:-} == --tests ]]; then
  "${r[@]}" "${args[@]}" --test "$p/route.rs" -o "$out/cases"
  "$out/cases" --test-threads 1
fi
