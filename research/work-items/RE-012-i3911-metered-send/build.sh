#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
work=${1:?new directory under work/}
mkdir "$work"
RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release -j4 \
    --manifest-path "$p/../RE-012-i3911-a-frame-send/Cargo.toml" --target-dir "$work/deps"
deps=$work/deps/release/deps
t=("$deps"/libtokio-*.rlib)
a=("$deps"/libtikv_jemallocator-*.rlib)
test "${#t[@]}:${#a[@]}" = 1:1
common=(rustc +1.95.0 --edition=2021 -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=4
        -Copt-level=3 -Ldependency="$deps" --extern="tokio=$t" --cap-lints allow)
for run in first second; do
    dir=$work/$run
    mkdir "$dir"
    "${common[@]}" -Ccodegen-units=2 --crate-type=rlib --crate-name=messages --out-dir="$dir" \
        "$p/../RE-008-node115-consensus-identity-batch-17/source/messages.rs"
    for limit in 2 3; do
        if [[ $run == second && $limit == 3 ]]; then continue; fi
        mkdir "$dir/$limit"
        "${common[@]}" -Ccodegen-units=3 -Csave-temps --crate-type=bin --extern="tikv_jemallocator=$a" \
            --crate-name=probe --extern="messages=$dir/libmessages.rlib" --out-dir="$dir/$limit" \
            -Cllvm-args=-inline-threshold=275 -Cllvm-args=-memssa-check-limit="$limit" "$p/probe.rs"
    done
done
