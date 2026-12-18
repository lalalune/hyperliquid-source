#!/usr/bin/env bash
src=$(dirname "$0")
set -euo pipefail
out=$1
mkdir "$out"
mkdir -p "$out/probe/src"
cp -r research/work-items/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys} "$out/probe/"
export CARGO_TARGET_DIR="$PWD/$out/support"
export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path src/node115-db/checkpoint-hash/Cargo.toml -p node115-abci -p rayon
export CARGO_TARGET_DIR="$PWD/$out/target"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
args=(--offline --release --locked -j4 --manifest-path "$out/probe/Cargo.toml")
cp research/work-items/RE-009-i3910-iterator-status/main.rs "$out/probe/src/main.rs"
cargo +1.95.0 build "${args[@]}"
d=$CARGO_TARGET_DIR/release/deps
libs=$PWD/$out/support/release/deps
cp "$src/main.rs" research/work-items/RE-009-i3910-slot-scan-match/rowerror.rs "$out/probe/src/"
rustc +1.95.0 --crate-type rlib --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
    -Ccodegen-units=16 -L "dependency=$d" --extern "alloy_primitives=$(echo "$d"/liballoy_primitives-*.rlib)" \
    "$src/plain.rs" -o "$out/libplain.rlib"
cargo +1.95.0 rustc "${args[@]}" -- -Ccodegen-units=8 -L "dependency=$libs" \
    --extern "rayon=$(echo "$libs"/librayon-*.rlib)" \
    --extern "node115_abci=$(echo "$libs"/libnode115_abci-*.rlib)" --extern "plain=$PWD/$out/libplain.rlib"
mkdir "$out/body"
for obj in "$d"/db_table_delete-*.db_table_delete.*.rcgu.o; do
    if nm "$obj" | grep -E ' [tT] .*(10checkpoint|5apply|6decode|4scan)17h' >/dev/null; then
        cp "$obj" "$out/body/"
    fi
done
nm -S "$out/body"/*.o | grep -E ' [tT] .*(10checkpoint|5apply|6decode|4scan)17h'
