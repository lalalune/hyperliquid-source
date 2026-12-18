#!/usr/bin/env bash
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
cache=$PWD/work/link-deps
cargo +1.95.0 build --release --locked --offline -j4 --target-dir "$cache" \
    --manifest-path research/work-items/RE-008-node115-consensus-links-drop-bytes/Cargo.toml
deps=$cache/release/deps
alloc=("$deps"/libtikv_jemallocator-*.rlib)
test "${#alloc[@]}" = 1
tmp=$(mktemp -d "$PWD/work/server-render.XXXXXXXX")
for build in first second negative; do
    mkdir "$tmp/$build"
    source="$packet/render.rs"
    if [[ "$build" == negative ]]; then
        source="$tmp/changed.rs"
        sed 's/"{}"/"x{}"/' "$packet/render.rs" >"$source"
    fi
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin \
        -Ldependency="$deps" -Ccodegen-units=1 --emit=obj -Crelocation-model=pie \
        --extern="tikv_jemallocator=$alloc" --crate-name=probe --crate-type=cdylib \
        -Csave-temps -Cllvm-args=-threads=4 --out-dir="$tmp/$build" "$source"
done
python3 -B "$packet/census.py" "$tmp" "$@"
