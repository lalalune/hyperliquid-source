#!/bin/bash
# Hold dependencies fixed within each profile. Run only Rust tests.
set -euo pipefail
out=$1
here=research/work-items/RE-004-i3913-b-segments/extended-layout
for profile in debug release; do
    dir="$out/b/$profile/deps"
    fees=("$dir"/libnode115_fees-*.rlib)
    test "${#fees[@]}" = 1
    flags=(-g)
    if [[ $profile = release ]]; then flags=(-C opt-level=3 -C lto=thin); fi
    for source in src/node115-fees/segments/src "$here"; do
        echo "$source $profile"
        rustc +1.95.0 --edition=2021 --test "$source/lib.rs" -C overflow-checks=on \
            -C relocation-model=static "${flags[@]}" -L dependency="$dir" \
            --extern node115_fees="${fees[0]}" -o "$out/paired-$profile"
        "$out/paired-$profile" --test-threads=1
    done
done
