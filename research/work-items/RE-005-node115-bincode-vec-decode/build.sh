#!/usr/bin/env bash
# Rebuild the identity harness with rustc 1.95.0. Usage: build.sh <out-dir>
# JEMALLOCATOR_RLIB must name a tikv-jemallocator 0.6.0 rlib built for
# x86_64-unknown-linux-gnu with opt-level 3 (any ThinLTO census target dir has
# one); DEPS is the directory holding its dependencies.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=$1
DEPS=${DEPS:-$root/work/target/thinlto-surge/x86_64-unknown-linux-gnu/release/deps}
JEMALLOCATOR_RLIB=${JEMALLOCATOR_RLIB:-$(ls "$DEPS"/libtikv_jemallocator-*.rlib | head -1)}
rm -rf "$out"; mkdir -p "$out/bin"
rustc +1.95.0 --version
R="rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target x86_64-unknown-linux-gnu"
$R --crate-type=lib --crate-name bincode_fork -Clinker-plugin-lto --out-dir "$out" \
    "$root/src/node115-bincode-container-codec/src/lib.rs"
$R --crate-type=lib --crate-name elems -Clinker-plugin-lto --out-dir "$out" "$here/harness/elems.rs"
$R --crate-type=bin --crate-name node115_bincode_vec_identity -Clto=thin -Csave-temps \
    --extern bincode_fork="$out/libbincode_fork.rlib" --extern elems="$out/libelems.rlib" \
    --extern tikv_jemallocator="$JEMALLOCATOR_RLIB" -L dependency="$DEPS" \
    --out-dir "$out/bin" "$here/harness/main.rs"
find "$out/bin" -name '*.bc' -delete
