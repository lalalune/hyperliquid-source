#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
base=research/work-items/RE-009-node115-db-table-delete
root="$PWD/${1:?new directory under work}"
mkdir "$root"
echo "7010a31b79d2089fe6e4e90780ae66a4b87c02304eaf2c2e46960d53e015ecc2  $base/Cargo.lock" | sha256sum -c -
export CARGO_TARGET_DIR="$root/support"
export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path src/node115-db/checkpoint-hash/Cargo.toml -p node115-abci -p rayon
libs=$CARGO_TARGET_DIR/release/deps
export CARGO_TARGET_DIR="$root/target"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$base/Cargo.toml"
d=$CARGO_TARGET_DIR/release/deps
for lane in account slot contract; do
    out=$root/$lane
    mkdir -p "$out/body"
    args=(--edition=2021 --cfg "$lane" -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d")
    for pkg in revm_bytecode serde rmp_serde tikv_jemallocator base64 rocksdb; do args+=(--extern "$pkg=$(echo "$d"/lib$pkg-*.rlib)"); done
    rustc +1.95.0 "${args[@]}" -Ccodegen-units=16 -Cembed-bitcode=yes --crate-name rows --crate-type rlib "$src/rows.rs" -o "$out/librows.rlib"
    rustc +1.95.0 "${args[@]}" -Ccodegen-units=8 -Clto=thin -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all -L "dependency=$libs" --extern "rayon=$(echo "$libs"/librayon-*.rlib)" --extern "node115_abci=$(echo "$libs"/libnode115_abci-*.rlib)" --extern rows="$out/librows.rlib" --crate-name probe "$src/main.rs" -o "$out/probe"
    cp "$out"/probe.probe.*.rcgu.o "$out/body/"
    nm -S "$out"/body/*.o | grep -E ' [tT] .*(10checkpoint|5apply|6decode|4scan)17h'
done
