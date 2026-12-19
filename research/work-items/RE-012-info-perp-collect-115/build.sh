#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
src=research/work-items/RE-012-info-dex-orders-115
mkdir -p "$d/src"
cp "$src"/{clearinghouses,perp_dex}.rs "$d/src/"
cat "$src/rows.rs" "$p/reserve.rs" >"$d/src/rows.rs"
cargo +1.95.0 build --release --locked --offline -j5 -p tikv-jemallocator \
    --manifest-path research/work-items/RE-015-node115-info-api-identity-batch-10/harness/Cargo.toml \
    --target-dir "$d/deps"
deps=$d/deps/release/deps
rustc +1.95.0 -O -C overflow-checks=yes --edition=2021 --crate-name support --crate-type rlib \
    research/work-items/RE-007-node115-dex-registry-limits/probe/support/src/lib.rs --out-dir "$d"
for mode in shared alone; do
    out=$d/$mode
    mkdir "$out"
    flags=("--remap-path-prefix=$d/src=l1/src/dex_registry" --edition=2021 -O -C overflow-checks=yes
           --out-dir "$out" -L dependency="$deps" -L dependency="$d" --extern support="$d/libsupport.rlib")
    rustc +1.95.0 "${flags[@]}" --cfg "$mode" -C codegen-units=2 --crate-type=rlib "$d/src/rows.rs"
    rustc +1.95.0 "${flags[@]}" -C codegen-units=5 -C lto=thin --crate-type=staticlib \
        --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" \
        research/work-items/RE-012-info-margin-rows-115/top.rs
    (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
(cd "$d" && sha256sum {shared,alone}/top.rows*.o)
