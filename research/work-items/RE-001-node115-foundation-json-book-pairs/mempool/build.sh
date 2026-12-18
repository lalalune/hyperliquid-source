#!/usr/bin/env bash
set -eu
out=$1
deps=$2
mkdir "$out"
d=$deps/x86_64-unknown-linux-gnu/release/deps
args=()
for lib in row_reads alt_evm_decode alt_evm_primitives serde serde_json tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
if [ "${3:-}" = control ]; then args+=(--cfg control); fi
rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 \
    -Ccodegen-units=16 -Clto=thin -Csave-temps -Coverflow-checks=on \
    -Csymbol-mangling-version=v0 --out-dir "$out" -L dependency="$d" \
    -L dependency="$deps/release/deps" "${args[@]}" --crate-name vector "$(dirname "$0")/vector.rs"
