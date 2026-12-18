#!/usr/bin/env bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
cache=$PWD/work/link-deps
cargo +1.95.0 build --release --locked --offline -j4 --target-dir "$cache" \
    --manifest-path research/work-items/RE-008-node115-consensus-links-drop-bytes/Cargo.toml
deps=$cache/release/deps
tokio=("$deps"/libtokio-*.rlib)
alloc=("$deps"/libtikv_jemallocator-*.rlib)
test "${#tokio[@]}" = 1
test "${#alloc[@]}" = 1
tmp=$(mktemp -d "$PWD/work/listener-event.XXXXXXXX")
base=$packet/../RE-008-node115-consensus-identity-batch-17/source/messages.rs
common=(rustc +1.95.0 --edition=2021 -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=4
        -Ldependency="$deps" --extern="tokio=$tokio" --cap-lints allow)
for build in first second; do
    out="$tmp/$build"
    mkdir "$out"
    "${common[@]}" -Copt-level=3 -Ccodegen-units=2 --crate-type=rlib --crate-name=messages --out-dir="$out" "$base"
    for variant in 3-2 3-1 2-1; do
        if [[ "$build" == second && "$variant" != 3-2 ]]; then continue; fi
        mkdir "$out/$variant"
        "${common[@]}" -Copt-level="${variant%-*}" -Ccodegen-units="${variant#*-}" --emit=obj \
            -Csave-temps --crate-type=cdylib --extern="tikv_jemallocator=$alloc" --crate-name=probe \
            -Cllvm-args=-inline-threshold=225 --extern="messages=$out/libmessages.rlib" \
            --out-dir="$out/$variant" "$packet/event.rs"
    done
done
python3 -B "$packet/census.py" "$tmp" "$@"
