#!/usr/bin/env bash
set -euo pipefail
here=$(dirname "$0")
dir=work/referrer-build
libs="$dir/out-a/release/deps"
rustc +1.95.0 -O --edition 2021 --crate-name model --crate-type rlib src/node115-referral-code/lib.rs --out-dir "$dir"
flags=(+1.95.0 --test -O -Coverflow-checks=yes --edition 2024 -L "dependency=$libs" --extern model="$dir/libmodel.rlib")
for name in chrono indexmap; do
    library=("$libs/lib$name"-*.rlib)
    test "${#library[@]}" = 1
    flags+=(--extern "$name=${library[0]}")
done
for case in original changed; do
    tmp="$dir/$case"
    mkdir -p "$tmp"
    cp "$dir/a/src/"{lib,l1_map,referral_total,register}.rs "$tmp"
    cat research/work-items/RE-004-node115-set-referrer/src/tests.rs "$here/checks.rs" >"$tmp/tests.rs"
    if [ "$case" = changed ]; then
        sed -i 's/< 1_000_000/<= 1_000_000/' "$tmp/register.rs"
    fi
    rustc "${flags[@]}" "$tmp/lib.rs" -o "$tmp/tests"
done
"$dir/original/tests" --test-threads=1 | sed -E 's/; finished in [0-9.]+s$//'
if "$dir/changed/tests" registration_matrix >"$dir/negative.log" 2>&1; then
    exit 1
fi
grep -A1 'left: InsufficientVolume' "$dir/negative.log"
grep -q 'right: Accepted' "$dir/negative.log"
