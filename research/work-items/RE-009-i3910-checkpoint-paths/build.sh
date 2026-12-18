#!/usr/bin/env bash
set -euo pipefail
src=$(dirname "$0")
out=${1:?new work subdirectory}
mkdir "$out"
cp "$src/probe.rs" "$out/"
export CARGO_TARGET_DIR="$PWD/$out/target"
base=research/work-items/RE-009-node115-checkpoint-scan-errors
cargo +1.95.0 build --release -j4 --offline --locked --lib --manifest-path "$base/Cargo.toml"
d=$CARGO_TARGET_DIR/release/deps
libs=("$d"/libtikv_jemallocator-*.rlib)
test "${#libs[@]}" -eq 1
rustc +1.95.0 -Vv
ar --version | head -1
cd "$out"
for n in 3 4; do
    mkdir "c$n"
    rustc +1.95.0 --edition=2021 --crate-type=staticlib -L "dependency=$d" \
        --extern "tikv_jemallocator=${libs[0]}" -Copt-level=3 -Coverflow-checks=yes \
        -Ccodegen-units="$n" -Clto=thin --target=x86_64-unknown-linux-gnu probe.rs -o "c$n/libprobe.a"
    (cd "c$n"
     mapfile -t members < <(ar t libprobe.a | grep '^libprobe\.probe\..*\.rcgu\.o$')
     test "${#members[@]}" -gt 0
     ar x libprobe.a "${members[@]}")
done
