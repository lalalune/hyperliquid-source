#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=${1:?new directory below work}
mkdir "$out"
mkdir -p "$out/probe"
cp -r research/work-items/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys,src} "$out/probe/"
export CARGO_TARGET_DIR="$PWD/$out/target"
export RUSTFLAGS=""
cargo +1.95.0 build --offline --release --locked -j4 --manifest-path "$out/probe/Cargo.toml" -p rocksdb -p tikv-jemallocator
d=$CARGO_TARGET_DIR/release/deps
for c in 16 1; do
    dir="$out/$c"
    mkdir "$dir"
    rustc +1.95.0 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$c" -Clto=thin \
        --crate-type staticlib --edition 2021 -Ldependency="$d" \
        --extern tikv_jemallocator="$(echo "$d"/libtikv_jemallocator-*.rlib)" \
        --extern rocksdb="$(echo "$d"/librocksdb-*.rlib)" "$src/write.rs" -o "$dir/probe.a"
    (cd "$dir"
     mapfile -t objs < <(ar t probe.a | grep -E '^probe\.(write\.|rocksdb-).*rcgu.o$')
     ar x probe.a "${objs[@]}"
     nm -SC *.o | grep -E ' [Tt] .*DBCommon.*::write$')
done
