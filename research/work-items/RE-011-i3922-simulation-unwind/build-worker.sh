#!/bin/bash
set -euo pipefail
d=$(dirname "$0")
root=$1
dest="$root/worker18"
mkdir -p "$dest"
sed '/^#\[path/,$d' "$d/../RE-011-i3922-task-release/output.rs" >"$dest/probe.rs"
cat "$d/worker.rs" >>"$dest/probe.rs"
t="$root/remap/release/deps"
j="$root/alloc/release/deps"
for method in call estimate; do
    mkdir -p "$dest/$method"
    rustc +1.95.0 --edition=2021 --crate-name=probe -O -Coverflow-checks=yes \
        -Ccodegen-units=1 -Csymbol-mangling-version=v0 -Clto=thin -Csave-temps \
        -Cllvm-args=-inline-cold-callsite-threshold=63 -Cllvm-args=-inline-memaccess-cost=6 \
        -Cllvm-args=-inline-threshold=350 --cfg "$method" -A private_interfaces \
        -L dependency="$t" --extern tokio="$(echo "$t"/libtokio-*.rlib)" \
        -L dependency="$j" --extern tikv_jemallocator="$(echo "$j"/libtikv_jemallocator-*.rlib)" \
        --out-dir "$dest/$method" "$dest/probe.rs"
done
