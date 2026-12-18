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
tmp=$(mktemp -d "$PWD/work/concise.XXXXXXXX")
for pass in first second control; do
    for kind in drop value summary; do
        units=4
        flags=()
        src=model.rs
        if [[ "$kind" != drop ]]; then
            units=16
            flags=(--cfg json -Ldependency="$sd" --extern="serde=$s" --extern="serde_json=$sj")
        fi
        if [[ "$kind" == summary ]]; then
            src=summary.rs
            if [[ "$pass" == control ]]; then flags+=(--cfg control); fi
        elif [[ "$pass" == control ]]; then
            units=2
        fi
        out=$tmp/$pass/$kind
        mkdir -p "$out"
        rustc +1.95.0 --crate-type=cdylib --edition=2021 -Copt-level=3 -Ccodegen-units="$units" \
            -Coverflow-checks=yes -Clto=thin -Cllvm-args=-threads=3 -Cllvm-args=-inline-threshold=225 \
            --cap-lints allow -Ldependency="$deps" --extern="tikv_jemallocator=$alloc" "${flags[@]}" \
            --emit=obj --crate-name=probe -Crelocation-model=pie --out-dir="$out" "$here/$src"
    done
done
python3 -B "$here/census.py" "$tmp" "$@"
