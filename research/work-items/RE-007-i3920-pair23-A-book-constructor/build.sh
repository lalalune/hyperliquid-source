#!/usr/bin/env bash
# From the repository root. Only host tests run. No linking of a Linux binary.
set -euo pipefail
p=$(dirname "$0")
d=${1:?pass a fresh output directory under work}
mkdir "$d"
v=src/node115-risk-spot-hold-reserve/vendor
for mode in linux host; do
    dst="$d/$mode"
    mkdir "$dst"
    cp "$p/book.rs" src/node115-base/src/l1_map.rs \
        research/work-items/RE-001-node115-l1map-sampler/jem.rs "$dst/"
    rust=(rustc +1.95.0 -Coverflow-checks=yes -Csymbol-mangling-version=v0 --out-dir "$dst" -Ldependency="$dst")
    if [ "$mode" = linux ]; then
        rust+=(--target x86_64-unknown-linux-gnu -O -Cembed-bitcode=yes)
    fi
    lib=("${rust[@]}" --crate-type=rlib --edition 2021)
    "${lib[@]}" --crate-name hashbrown "$v/hashbrown-0.15.2/src/lib.rs"
    "${lib[@]}" --crate-name equivalent "$v/equivalent-1.0.3/src/lib.rs"
    "${lib[@]}" --crate-name indexmap "$v/indexmap-2.7.1/src/lib.rs" --cfg 'feature="std"' \
        --extern hashbrown="$dst/libhashbrown.rlib" --extern equivalent="$dst/libequivalent.rlib"
    probe=("${rust[@]}" --edition 2024 --crate-name book "$dst/book.rs" --extern indexmap="$dst/libindexmap.rlib")
    if [ "$mode" = linux ]; then
        "${probe[@]}" --emit=obj -Cllvm-args=-inline-cold-callsite-threshold=0
        "${probe[@]}" --emit=obj="$dst/default.o"
        rustc +1.95.0 --edition 2021 --target x86_64-unknown-linux-gnu -O --emit=obj \
            research/work-items/RE-007-node115-m-dex-registry-a/book.rs -o "$dst/old.o"
    else
        "${probe[@]}" --test --emit=link="$dst/tests"
        "$dst/tests" --test-threads=1 tests::
    fi
done
