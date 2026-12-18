#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
w=${1:?parent build directory}
deps=$w/deps/release/deps
t=("$deps"/libtokio-*.rlib)
a=("$deps"/libtikv_jemallocator-*.rlib)
test "${#t[@]}:${#a[@]}" = 1:1
for run in first second; do
    for n in 2 3; do
        if [[ $run == second && $n == 3 ]]; then continue; fi
        dir=$w/$run/stored$n
        mkdir -p "$dir"
        rustc +1.95.0 --edition=2021 -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=4 \
            -Copt-level=3 -Ldependency="$deps" --extern="tokio=$t" --cap-lints allow \
            -Ccodegen-units="$n" -Csave-temps --crate-type=bin --extern="tikv_jemallocator=$a" \
            --crate-name=probe --extern="messages=$w/$run/libmessages.rlib" --out-dir="$dir" \
            -Cllvm-args=-inline-threshold=275 -Cllvm-args=-memssa-check-limit=2 "$p/probe.rs"
    done
done
