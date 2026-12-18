#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=${1:?fresh directory one level below work}
mkdir "$out"
mkdir -p "$out/probe/src"
cp -r research/work-items/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys} "$out/probe/"
export CARGO_TARGET_DIR="$PWD/$out/target"
export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
args=(--offline --release --locked -j4 --manifest-path "$out/probe/Cargo.toml")
# Populate the locked dependency directory for the separate row library.
cp research/work-items/RE-009-i3910-iterator-status/main.rs "$out/probe/src/main.rs"
cargo +1.95.0 build "${args[@]}"
d=$CARGO_TARGET_DIR/release/deps
alloy=("$d"/liballoy_primitives-*.rlib)
test "${#alloy[@]}" = 1
cp "$src/main.rs" "$out/probe/src/main.rs"
for variant in split local both; do
    flags=()
    case "$variant" in
        local) flags+=(--cfg local_push --cfg local_drop);;
        both) flags+=(--cfg local_push);;
    esac
    sub=$PWD/$out/$variant
    mkdir "$sub"
    rustc +1.95.0 --crate-type rlib --edition=2021 -C opt-level=3 -C overflow-checks=yes \
        -C codegen-units=16 --crate-name rows18 -L "dependency=$d" \
        --extern "alloy_primitives=${alloy[0]}" "${flags[@]}" "$src/rows.rs" -o "$sub/librows18.rlib"
    cargo +1.95.0 rustc "${args[@]}" -- -Ccodegen-units=8 --extern "rows18=$sub/librows18.rlib"
    for obj in "$d"/db_table_delete-*.db_table_delete.*.rcgu.o; do
        if nm "$obj" | grep -E ' [tT] .*4scan17h' >/dev/null; then
            mv "$obj" "$sub/"
        fi
    done
    nm -S "$sub"/*.o | grep ' [tT] .*4scan17h'
done
