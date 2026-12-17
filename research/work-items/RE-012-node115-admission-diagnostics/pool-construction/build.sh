#!/usr/bin/env bash
set -eu
d=$1/release/deps
out=$1/pool
args=()
for crate in node115_base tikv_jemallocator tokio parking_lot; do
    libs=("$d"/lib"$crate"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$crate=${libs[0]}")
done
rustc +1.95.0 --edition=2024 -O -Adead_code -Crelocation-model=pie \
    -Cllvm-args=-inline-threshold=80 -Cllvm-args=-inlinehint-threshold=80 \
    -L dependency="$d" "${args[@]}" --crate-type=staticlib -Clto=thin \
    -Ccodegen-units=1 -Csave-temps --out-dir "$out" "$out/projection.rs"
