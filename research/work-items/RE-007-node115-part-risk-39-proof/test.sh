#!/bin/bash
set -euo pipefail
deps=work/r39/release/deps
indexmap=("$deps"/libindexmap-*.rlib)
jem=("$deps"/libtikv_jemallocator-*.rlib)
[[ ${#indexmap[@]} == 1 && ${#jem[@]} == 1 ]]
rustc +1.95.0 --edition=2021 --test -C opt-level=3 -C overflow-checks=yes \
    -L dependency="$deps" --extern indexmap="${indexmap[0]}" \
    --extern tikv_jemallocator="${jem[0]}" "$(dirname "$0")"/duplicate.rs \
    -o work/r39/duplicate
work/r39/duplicate --test-threads=1
