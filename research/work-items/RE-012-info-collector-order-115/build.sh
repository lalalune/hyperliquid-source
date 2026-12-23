#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh output under work}
cache=${2:?allocator cache under work}
[[ "$d" == work/* && ! -e "$d" && "$cache" == work/* ]]
src=research/work-items/RE-012-info-dex-orders-115
mkdir -p "$d"/{src,side,chain}
cp "$p/levels.rs" research/work-items/RE-006-i3915-perp-rows/row.rs "$d/src/"
rustc +1.95.0 -O --edition 2024 -Coverflow-checks=yes --crate-type rlib -Ccodegen-units=2 \
    -Cllvm-args=-disable-tail-duplicate -Cllvm-args=-misched-fusion=false --out-dir "$d/side" "$d/src/levels.rs"
(cd "$d/side" && ar x liblevels.rlib)
cp "$src"/{clearinghouses,perp_dex}.rs "$d/src/"
cat "$src/rows.rs" research/work-items/RE-012-info-perp-collect-115/reserve.rs >"$d/src/rows.rs"
cargo +1.95.0 build --release --locked --offline -j2 -p tikv-jemallocator \
    --manifest-path research/work-items/RE-015-node115-info-api-identity-batch-10/harness/Cargo.toml \
    --target-dir "$cache"
deps=$cache/release/deps
rustc +1.95.0 -O -C overflow-checks=yes --edition=2021 --crate-name support --crate-type rlib \
    research/work-items/RE-007-node115-dex-registry-limits/probe/support/src/lib.rs --out-dir "$d"
out=$d/chain
flags=("--remap-path-prefix=$d/src=l1/src/dex_registry" --edition=2021 -O -C overflow-checks=yes
       --out-dir "$out" -L dependency="$deps" -L dependency="$d" --extern support="$d/libsupport.rlib")
rustc +1.95.0 "${flags[@]}" --cfg shared -C codegen-units=2 --crate-type=rlib "$d/src/rows.rs"
rustc +1.95.0 "${flags[@]}" -C codegen-units=5 -C lto=thin --crate-type=staticlib \
    --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" \
    research/work-items/RE-012-info-margin-rows-115/top.rs \
    -Cllvm-args=-disable-postra-machine-sink -Cllvm-args=-split-spill-mode=size
(cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
(cd "$d" && sha256sum side/*.o chain/*.o)
