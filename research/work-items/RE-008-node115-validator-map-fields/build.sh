#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
packets=$PWD/research/work-items
cache=$PWD/work/link-deps
json=$PWD/work/stakes-field-deps
cargo +1.95.0 build --locked --offline --release -j4 --target-dir "$cache" \
    --manifest-path "$packets/RE-008-node115-consensus-links-drop-bytes/Cargo.toml"
cargo +1.95.0 build --locked --offline --release -j4 --target-dir "$json" -p cons \
    --manifest-path "$packets/RE-008-node115-serde-json-newtype-variant/harness/Cargo.toml"
deps=$cache/release/deps
sd=$json/release/deps
alloc=("$deps"/libtikv_jemallocator-*.rlib)
s=("$sd"/libserde-*.rlib)
sj=("$sd"/libserde_json-*.rlib)
co=("$sd"/libcons-*.rlib)
test "${#alloc[@]}:${#s[@]}:${#sj[@]}:${#co[@]}" = 1:1:1:1
tmp=$(mktemp -d "$PWD/work/validator-map-fields.XXXXXXXX")
rustc +1.95.0 -Vv
for mode in stake-first stake-second stake-direct round-first round-second round-direct; do
    flags=()
    if [[ $mode == round-* ]]; then flags+=(--cfg rounds); fi
    if [[ $mode == *-direct ]]; then flags+=(--cfg direct); fi
    mkdir "$tmp/$mode"
    scratch=$(mktemp -d "$tmp/objects.XXXXXXXX")
    rustc +1.95.0 --crate-type=bin --edition=2021 -Copt-level=3 -Ccodegen-units=16 \
        -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=3 -Csave-temps \
        -Ldependency="$deps" --extern="tikv_jemallocator=$alloc" -Ldependency="$sd" \
        --extern="serde=$s" --extern="serde_json=$sj" --extern="cons=$co" "${flags[@]}" \
        --crate-name=probe -Crelocation-model=pie --out-dir="$scratch" "$here/probe.rs"
    cp "$scratch"/probe.probe*.o "$tmp/$mode/"
    python3 -c 'import sys, shutil; shutil.rmtree(sys.argv[1])' "$scratch"
done
python3 -B "$here/census.py" "$tmp" "$@"
