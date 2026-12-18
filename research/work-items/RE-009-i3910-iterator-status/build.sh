#!/usr/bin/env bash
set -euo pipefail
out=${1:?fresh work subdirectory}
mkdir "$out"
mkdir -p "$out/probe/src" "$out/objects"
cp -r research/work-items/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys} "$out/probe/"
cp "$(dirname "$0")/main.rs" "$out/probe/src/main.rs"
export CARGO_TARGET_DIR="$PWD/$out/target"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
cargo +1.95.0 rustc --offline --release --locked -j4 --manifest-path "$out/probe/Cargo.toml" -- -Ccodegen-units=4
for obj in "$CARGO_TARGET_DIR"/release/deps/db_table_delete-*.{db_table_delete.,rocksdb-}*.rcgu.o; do
    if nm "$obj" | grep -E ' [tT] .*Iterator.*6status17h' >/dev/null; then
        cp "$obj" "$out/objects/"
    fi
done
nm -S "$out"/objects/*.o | grep ' [tT] .*Iterator.*6status17h'
