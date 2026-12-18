#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
packets=$PWD/research/work-items
cache=$PWD/work/link-deps
json=$PWD/work/concise-deps
cargo +1.95.0 build --locked --offline --release -j4 --target-dir "$cache" \
    --manifest-path "$packets/RE-008-node115-consensus-links-drop-bytes/Cargo.toml"
cargo +1.95.0 build --locked --offline --release -j4 --target-dir "$json" -p cons \
    --manifest-path "$packets/RE-008-node115-consensus-json-value-serialize/harness/Cargo.toml"
deps=$cache/release/deps
sd=$json/release/deps
alloc=("$deps"/libtikv_jemallocator-*.rlib)
s=("$sd"/libserde-*.rlib)
sj=("$sd"/libserde_json-*.rlib)
test "${#alloc[@]}:${#s[@]}:${#sj[@]}" = 1:1:1
tmp=$(mktemp -d "$PWD/work/optional-stakes.XXXXXXXX")
rustc +1.95.0 -Vv
for mode in first second short; do
    flags=()
    if [[ $mode == short ]]; then flags=(--cfg short); fi
    mkdir "$tmp/$mode"
    rustc +1.95.0 --crate-type=cdylib --edition=2021 -Copt-level=3 -Ccodegen-units=16 \
        -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=3 -Cllvm-args=-inline-threshold=225 \
        -Ldependency="$deps" --extern="tikv_jemallocator=$alloc" -Ldependency="$sd" \
        --extern="serde=$s" --extern="serde_json=$sj" "${flags[@]}" --emit=obj --crate-name=probe \
        -Crelocation-model=pie --out-dir="$tmp/$mode" "$here/probe.rs"
done
python3 -B "$here/census.py" "$tmp" "$@"
