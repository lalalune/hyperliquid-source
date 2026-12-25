#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?fresh directory under work}
mkdir "$out"
out=$(cd "$out" && pwd)
export CARGO_TARGET_DIR="$out/deps" CARGO_INCREMENTAL=0
# Keep path-sensitive panic data comparable without embedding the local checkout.
root=$(cd "$here/../../.." && pwd)
export CARGO_ENCODED_RUSTFLAGS="-Cembed-bitcode=yes"$'\x1f'"-Coverflow-checks=yes"$'\x1f'"--cap-lints=allow"$'\x1f'"--remap-path-prefix=$root=/checkout"
cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$here/Cargo.toml" \
    -p rmp-serde -p serde -p rocksdb -p chrono -p tikv-jemallocator
d="$CARGO_TARGET_DIR/release/deps"
flags=(+1.95.0 --edition 2021 -Copt-level=3 -Coverflow-checks=yes
       -Ccodegen-units=8 -Clto=thin -Cllvm-args=-threads=1 -L "dependency=$d")
for pkg in rocksdb tikv_jemallocator rmp_serde serde chrono; do
    paths=("$d"/lib$pkg-*.rlib)
    test "${#paths[@]}" = 1
    flags+=(--extern "$pkg=${paths[0]}")
done
rustc "${flags[@]}" --crate-type=rlib --crate-name=table "$here/table.rs" -o "$out/libtable.rlib"
rustc "${flags[@]}" --extern "table=$out/libtable.rlib" \
    --crate-type=staticlib --crate-name=probe "$here/archive.rs" -o "$out/probe.a"
(cd "$out"
    mapfile -t names < <(ar t probe.a |grep -E '^probe\.probe\..*rcgu.o$')
    test "${#names[@]}" -gt 0
    ar x probe.a "${names[@]}"
    mkdir data
    mapfile -t rocks < <(ar t probe.a |grep -E '^probe\.rocksdb-.*rcgu.o$')
    test "${#rocks[@]}" -gt 0
    (cd data && ar x ../probe.a "${rocks[@]}")
    rm probe.a
    nm -SC *.o|grep ' [Tt] store$')
