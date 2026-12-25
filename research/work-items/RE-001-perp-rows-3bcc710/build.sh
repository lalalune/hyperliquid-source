#!/bin/bash
set -eu
p=research/work-items/RE-001-vote-map-3bcbb10
q=work/${1:?fresh directory}
mkdir "$q"
sed '/^pub type Digest/,$d' "$p/lib.rs" >"$q/lib.rs"
sed -e '1,2d' -e '/^pub fn anchor/,$d' -e 's/empty_rows_3dafb40/collect/g' -e 's/Vec<(usize, (Vec<Item>, u64))>/L1Map<usize, (Vec<Item>, u64)>/' research/work-items/RE-004-i3908-b4-order-and-position-values/harness/l1/src/assets.rs |sed '$d' >>"$q/lib.rs"
for units in 16 8 4; do
 out="$q/perp-$units"
 mkdir "$out"
 flags=(--edition=2021 -O --target x86_64-unknown-linux-gnu -Ccodegen-units="$units" -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out" -Cembed-bitcode=yes)
 rustc +1.95.0 "${flags[@]}" --crate-name state --crate-type rlib "$q/lib.rs"
 rustc +1.95.0 "${flags[@]}" --crate-name driver --crate-type bin -Csave-temps -Clto=thin -Clinker=true --extern state="$out/libstate.rlib" "$p/driver.rs"
done
