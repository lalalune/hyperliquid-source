#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=$1
mkdir "$out"
mkdir -p "$out/probe/src" "$out/body"
cp -r research/work-items/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys} "$out/probe/"
cp "$src/main.rs" research/work-items/RE-009-i3910-slot-scan-match/rowerror.rs "$out/probe/src/"
manifest=$out/probe/Cargo.toml
cargo +1.95.0 update --offline --manifest-path "$manifest" -p bytes --precise 1.11.1
echo "9f8c7118d58cf21f1f81acafa6e44affa97c7717786addbed5e0eab4b6240057  $out/probe/Cargo.lock" | sha256sum -c -
export CARGO_TARGET_DIR="$PWD/$out/support"
export RUSTFLAGS="-Cembed-bitcode=yes -Coverflow-checks=yes"
cargo +1.95.0 build --offline --locked --release -j4 --manifest-path src/node115-db/checkpoint-hash/Cargo.toml -p node115-abci -p rayon
libs=$CARGO_TARGET_DIR/release/deps
export CARGO_TARGET_DIR="$PWD/$out/target"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cargo +1.95.0 rustc --offline --locked --release -j4 --manifest-path "$manifest" -- -Ccodegen-units=8 \
    -L "dependency=$libs" --extern "rayon=$(echo "$libs"/librayon-*.rlib)" \
    --extern "node115_abci=$(echo "$libs"/libnode115_abci-*.rlib)"
cp "$CARGO_TARGET_DIR"/release/deps/db_table_delete-*.db_table_delete.*.rcgu.o "$out/body/"
nm -S "$out/body"/*.o | grep -E ' [tT] .*(StoredCode.*11deserialize|6decode|6custom|9any_inner|10checkpoint)17h'
mkdir "$out/revm"
cp "$CARGO_TARGET_DIR"/release/deps/db_table_delete-*.revm_bytecode-*.rcgu.o "$out/revm/"
mkdir "$out/local"
for obj in "$out/body"/*.rcgu.o; do
    if nm "$obj" | grep -E ' [tT] .*StoredCode.*11deserialize17h' >/dev/null; then
        cp "$obj" "$out/local/"
    fi
done
