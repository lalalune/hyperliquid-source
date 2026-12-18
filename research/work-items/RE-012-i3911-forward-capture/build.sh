#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
w=${1:?fresh work directory}
mkdir -p "$w"
RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release -j3 \
    --manifest-path "$p/../RE-012-i3911-a-frame-send/Cargo.toml" --target-dir "$w/deps"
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
        "$p/../RE-008-node115-consensus-identity-batch-17/source/messages.rs"
    "${flags[@]}" -Ccodegen-units=2 --crate-type=rlib --crate-name=links_up --out-dir="$out" \
        "$p/../RE-008-node115-consensus-composite-drop-5a5ba50/links-up/src/lib.rs"
    for variant in forward receiver plain; do
        if [[ $variant == plain && $run == second ]]; then continue; fi
        opts=(-Cllvm-args=-force-import-all)
        n=6
        src=forward
        if [[ $variant == plain ]]; then opts=(); fi
        if [[ $variant == receiver ]]; then n=3; src=receiver; fi
        mkdir -p "$out/$variant"
        "${flags[@]}" -Ccodegen-units="$n" -Csave-temps --crate-type=bin --crate-name=probe \
            --extern="tikv_jemallocator=$a" --extern="messages=$out/libmessages.rlib" \
            --extern="links_up=$out/liblinks_up.rlib" --out-dir="$out/$variant" \
            -Cllvm-args=-inline-threshold=225 "${opts[@]}" "$p/$src.rs" 2>"$out/$variant/diagnostics.log"
    done
done
