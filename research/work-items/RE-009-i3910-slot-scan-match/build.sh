#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=${1:?fresh work directory}
old=research/work-items/RE-009-i3910-slot-scan
mkdir "$out"
mkdir -p "$out/probe/src"
cp -r research/work-items/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys} "$out/probe/"
export CARGO_TARGET_DIR="$PWD/$out/target"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
args=(--offline --release --locked -j4 --manifest-path "$out/probe/Cargo.toml")
cp research/work-items/RE-009-i3910-iterator-status/main.rs "$out/probe/src/main.rs"
cargo +1.95.0 build "${args[@]}"
d=$CARGO_TARGET_DIR/release/deps
alloy=("$d"/liballoy_primitives-*.rlib)
test "${#alloy[@]}" = 1
cp "$old/main.rs" "$out/probe/src/main.rs"
rustc +1.95.0 --crate-type rlib --edition=2021 -C opt-level=3 -C overflow-checks=yes \
    -C codegen-units=16 --crate-name rows18 -L "dependency=$d" \
    --extern "alloy_primitives=${alloy[0]}" "$src/rows.rs" -o "$out/librows18.rlib"
cargo +1.95.0 rustc "${args[@]}" -- -Ccodegen-units=8 --extern "rows18=$PWD/$out/librows18.rlib"
for obj in "$d"/db_table_delete-*.db_table_delete.*.rcgu.o; do
    if nm "$obj" | grep -E ' [tT] .*4scan17h' >/dev/null; then
        cp "$obj" "$out/"
    fi
done
nm -S "$out"/*.o | grep ' [tT] .*4scan17h'
# Retain the std::io::Error drop symbol and isolate MessagePack deserialization.
cp "$src/main.rs" "$out/probe/src/main.rs"
mkdir "$out/combined"
cargo +1.95.0 rustc "${args[@]}" -- -Ccodegen-units=8 --cfg combined --extern "rows18=$PWD/$out/librows18.rlib"
for obj in "$d"/db_table_delete-*.db_table_delete.*.rcgu.o; do
    if test ! -e "$out/${obj##*/}" && nm "$obj" | grep -E ' [tT] .*4scan17h' >/dev/null; then
        cp "$obj" "$out/combined/"
    fi
done
nm -S "$out/combined"/*.o | grep ' [tT] .*4scan17h'
