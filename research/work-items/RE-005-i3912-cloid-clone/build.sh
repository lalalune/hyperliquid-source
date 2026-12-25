#!/usr/bin/env bash
set -euo pipefail
mkdir "$1"
out=$(realpath "$1")
src=$(realpath "$(dirname "$0")/action.rs")
harness=research/work-items/RE-005-i3912-action-clone/harness
cargo +1.95.0 build --manifest-path "$harness/Cargo.toml" --locked --offline -j 4 \
    --release -p tikv-jemallocator --target-dir "$out"
deps="$out/release/deps"
lib=("$deps"/libtikv_jemallocator-*.rlib)
test "${#lib[@]}" = 1
for mode in slice vector; do
    mkdir "$out/$mode"
    args=()
    if [[ $mode == vector ]]; then args+=(--cfg control); fi
    rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin \
        -C codegen-units=4 -C save-temps --extern "tikv_jemallocator=${lib[0]}" \
        -L "dependency=$deps" --out-dir "$out/$mode" --emit=obj "${args[@]}" "$src"
done
