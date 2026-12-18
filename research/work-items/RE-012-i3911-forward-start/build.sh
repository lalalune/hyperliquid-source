#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
items=research/work-items
w=${1:?fresh work directory}
mkdir -p "$w"
RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release -j3 \
    --manifest-path "$items/RE-012-i3911-a-frame-send/Cargo.toml" --target-dir "$w/deps"
deps=$w/deps/release/deps
t=("$deps"/libtokio-*.rlib)
a=("$deps"/libtikv_jemallocator-*.rlib)
test "${#t[@]}:${#a[@]}" = 1:1
flags=(rustc +1.95.0 --edition=2021 -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=3
       -Copt-level=3 -Ldependency="$deps" --extern="tokio=$t" --cap-lints allow)
for run in first second; do
    out=$w/$run
    mkdir -p "$out"
    "${flags[@]}" -Ccodegen-units=2 --crate-type=rlib --crate-name=messages --out-dir="$out" \
        "$items/RE-008-node115-consensus-identity-batch-17/source/messages.rs"
    "${flags[@]}" -Ccodegen-units=2 --crate-type=rlib --crate-name=links_up --out-dir="$out" \
        "$items/RE-008-node115-consensus-composite-drop-5a5ba50/links-up/src/lib.rs"
    "${flags[@]}" --crate-type=rlib --out-dir="$out" "$p/launch.rs"
    for mode in pair ordered flat; do
        if [[ $mode != pair && $run == second ]]; then continue; fi
        mkdir -p "$out/$mode"
        units=4
        if [[ $mode == ordered ]]; then units=1; fi
        "${flags[@]}" -Ccodegen-units="$units" -Csave-temps --crate-type=bin --crate-name=probe \
            --extern="tikv_jemallocator=$a" --extern="messages=$out/libmessages.rlib" \
            --extern="links_up=$out/liblinks_up.rlib" --extern="launch=$out/liblaunch.rlib" \
            --out-dir="$out/$mode" --cfg "$mode" "$p/start.rs"
    done
done
