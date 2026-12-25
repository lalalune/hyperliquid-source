#!/bin/bash
set -euo pipefail
out=$1
d=$(dirname "$0")
for mode in debug release; do
    dir="$out/b/$mode/deps"
    deps=("$dir"/libnode115_fees-*.rlib)
    segments=("$dir"/libnode115_fee_segments-*.rlib)
    test "${#segments[@]}" = 1
    test "${#deps[@]}" = 1
    opt=(-g)
    if [[ $mode = release ]]; then opt=(-C opt-level=3 -C lto=thin); fi
    rustc +1.95.0 --edition=2021 -C overflow-checks=on -C relocation-model=static \
        "${opt[@]}" -L dependency="$dir" --extern node115_fees="${deps[0]}" \
        --extern node115_fee_segments="${segments[0]}" \
        "$d/vectors.rs" -o "$out/consumer-$mode"
done
python3 -B "$d/check.py" "$out/consumer-debug" "$out/consumer-release"
