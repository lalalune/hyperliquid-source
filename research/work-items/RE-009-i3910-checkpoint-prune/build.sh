#!/usr/bin/env bash
set -euo pipefail
q=$(dirname "$0")
out=${1:?new output folder}
mkdir "$out"
d=$PWD/$out/deps/release/deps
export CARGO_TARGET_DIR=$PWD/$out/deps
cargo +1.95.0 build --release --locked --offline --lib -j4 \
    --manifest-path research/work-items/RE-009-node115-abci-maintenance-identity/probe/Cargo.toml
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes --target=x86_64-unknown-linux-gnu)
rustc +1.95.0 -Vv
ar --version | head -1
rustc +1.95.0 "${flags[@]}" --crate-name order --crate-type rlib -Ccodegen-units=16 \
    "$q/order.rs" -o "$out/liborder.rlib"
for dep in tikv_jemallocator anyhow chrono; do
    files=("$d"/lib"$dep"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$dep=${files[0]}")
done
for build in split local; do
    mkdir "$out/$build"
    opts=(--extern "order=$out/liborder.rlib")
    if [[ $build == local ]]; then opts=(--cfg local_sort); fi
    rustc +1.95.0 "${flags[@]}" --crate-name prune --crate-type staticlib -L "dependency=$d" \
        -Ccodegen-units=8 -Clto=thin -Cllvm-args=-import-instr-limit=100 "${opts[@]}" \
        "$q/prune.rs" -o "$out/$build/libprune.a"
    (cd "$out/$build"
     mapfile -t members < <(ar t libprune.a | grep '^libprune\.prune\..*\.rcgu\.o$')
     test "${#members[@]}" -gt 0
     ar x libprune.a "${members[@]}")
done
