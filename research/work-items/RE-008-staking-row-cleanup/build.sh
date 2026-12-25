#!/bin/bash
# SPDX-License-Identifier: MIT
set -eu
here=$(dirname "$0")
base=research/work-items/RE-008-staking-row-constructors
dir=$PWD/work/${1:?fresh build name}
bash "$base/build.sh" "$1"
deps=$dir/x86_64-unknown-linux-gnu/release/deps
jem=("$deps"/libtikv_jemallocator-*.rlib)
for mode in growth bulk; do
    out=$dir/$mode
    mkdir "$out"

    n=8
    if [[ $mode == growth ]]; then
        n=6
        cat "$base/probe.rs" "$here/context.rs" >"$out/probe.rs"
    else
        cp "$dir/control/probe.rs" "$out/"
    fi
    (
        cd "$out"
        rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
            -Csymbol-mangling-version=v0 --crate-type=cdylib -Clto=thin \
            -Ccodegen-units="$n" -Cllvm-args=-threads=4 -Csave-temps -Clinker=true \
            -Ldependency="$deps" --extern tikv_jemallocator="$jem" \
            --extern types=../typed/libtypes.rlib probe.rs
    )
done
