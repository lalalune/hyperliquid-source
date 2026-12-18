#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=${1:?fresh work subdirectory}
mkdir "$out"
mkdir -p "$out/probe/src"
cp -r research/work-items/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys} "$out/probe/"
cp "$src/main.rs" "$out/probe/src/main.rs"
export CARGO_TARGET_DIR="$PWD/$out/target"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
for cgu in 2 256; do
    cargo +1.95.0 rustc --locked --release --offline -j4 --manifest-path "$out/probe/Cargo.toml" -- -Ccodegen-units=$cgu
    mkdir "$out/$cgu"
    mv "$CARGO_TARGET_DIR"/release/deps/db_table_delete-*.db_table_delete.*.rcgu.o "$out/$cgu/"
done
