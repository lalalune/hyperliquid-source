#!/bin/bash
set -euo pipefail
dir=$1
out=$2
deps=$dir/x86_64-unknown-linux-gnu/release/deps
libs=("$deps"/libalt_state_decode-*.rlib)
test "${#libs[@]}" = 1
mkdir "$out"
sed '/^fn main()/,$d' "$dir/probes/state/b/src/main.rs" >"$out/main.rs"
cat "$(dirname "$0")/collect.rs" >>"$out/main.rs"
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 --crate-type bin \
    -Csymbol-mangling-version=v0 -Ccodegen-units=8 -Copt-level=3 -Coverflow-checks=on \
    -Cllvm-args=-import-instr-limit=95 -Csave-temps -Clto=thin -Clinker=true \
    -L "dependency=$dir/release/deps" -L "dependency=$deps" --extern "alt_state_decode=${libs[0]}" \
    "$out/main.rs" --out-dir "$out"
