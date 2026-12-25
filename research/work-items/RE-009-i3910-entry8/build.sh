#!/usr/bin/env bash
# From the repository root. Only Rust objects and bindings, no target or probe execution.
set -euo pipefail
name=${1:?fresh directory name under work}
[[ "$name" != */* ]]
out=$PWD/work/$name
src=$(cd "$(dirname "$0")" && pwd)
mkdir "$out"
mkdir -p "$out/deps/src" "$out/input"
cp -r research/work-items/RE-009-node115-db-table-delete/{Cargo.toml,Cargo.lock,rocks-sys} "$out/deps/"
echo 'fn main() {}' >"$out/deps/src/main.rs"
cp "$src"/{table.rs,entry.rs} src/node115-base/src/build_mode.rs "$out/input/"

rocks=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/rocksdb-0.21.0)
test "${#rocks[@]}" = 1
test -f "${rocks[0]}/src/db_iterator.rs"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target"
export RUSTFLAGS="--remap-path-prefix=${rocks[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb"
cargo +1.95.0 build --release --offline --locked -j1 --manifest-path "$out/deps/Cargo.toml" \
    -p rocksdb -p tikv-jemallocator
d="$out/target/release/deps"
flags=(+1.95.0 --edition 2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin
       -Cllvm-args=-threads=1 -L "dependency=$d")
for pkg in rocksdb tikv_jemallocator; do
    libs=("$d"/lib"$pkg"-*.rlib)
    test "${#libs[@]}" = 1
    flags+=(--extern "$pkg=${libs[0]}")
done
for variant in primary ctl_threshold ctl_endian ctl_wrap ctl_guard; do
    dest=$out/$variant
    mkdir "$dest"
    rustc "${flags[@]}" --cfg "$variant" --crate-type=rlib --crate-name=table \
        "$out/input/table.rs" -o "$dest/libtable.rlib"
    rustc "${flags[@]}" --cfg "$variant" -Ccodegen-units=16 --crate-type=staticlib --crate-name=probe \
        --extern "table=$dest/libtable.rlib" "$out/input/entry.rs" -o "$dest/probe.a"
    (
        cd "$dest"
        mapfile -t names < <(ar t probe.a | grep -E '^probe\.(probe|libtable|rocksdb|alloc|core).*rcgu\.o$')
        test "${#names[@]}" -gt 4
        ar x probe.a "${names[@]}"
        rm probe.a
    )
done
