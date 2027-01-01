#!/usr/bin/env bash
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
d=research/work-items/RE-001-foundation-kind-json
deps=$1/x86_64-unknown-linux-gnu/release/deps
lib=("$deps"/libtikv_jemallocator-*.rlib)
test "${#lib[@]}" = 1
for config in 4-60 5-60 5-65; do
    units=${config%-*}
    limit=${config#*-}
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
        -Ccodegen-units="$units" --target x86_64-unknown-linux-gnu \
        -L dependency="$deps" --extern tikv_jemallocator="${lib[0]}" \
        --crate-type lib --emit=obj --out-dir "$2/$config" \
        -Cllvm-args=-import-instr-limit="$limit" -Csymbol-mangling-version=v0 "$d/cleanup.rs"
done
