#!/bin/bash
set -eu
p=$(dirname "$0")
base=research/work-items/RE-008-staking-sorted-rows
d=$PWD/work/$1
# Use the earlier locked build for the allocator and shared sort instances.
# Replay the source pinned by sorted-rows before L1Map::remove changed.
root=$PWD
(
    stage=$(mktemp -d "$root/work/rows.XXXXXXXX")
    cd "$stage"
    mkdir -p src/node115-base/src
    ln -s "$root/work" work
    for dep in "$root"/src/*; do
        if [[ $dep != "$root/src/node115-base" ]]; then ln -s "$dep" src/; fi
    done
    git -C "$root" show 25c55fd3c2f99d70984c6934ba8aa517ee2ea7c7:src/node115-base/src/l1_map.rs >src/node115-base/src/l1_map.rs
    bash "$root/$base/build.sh" "$1" a
)
deps=$d/x86_64-unknown-linux-gnu/release/deps
jem=("$deps"/libtikv_jemallocator-*.rlib)
mkdir "$d"/{matched,control,typed}
cp "$p/types.rs" "$d/l1_map.rs" "$d/typed/"
(
    cd "$d/typed"
    rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
        -Csymbol-mangling-version=v0 --crate-type=rlib types.rs
)
for mode in matched control; do
    if [[ $mode = matched ]]; then
        cp "$p/probe.rs" "$d/$mode/"
    else
        cp "$base/probe.rs" "$d/$mode/"
    fi
    (
        cd "$d/$mode"
        rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes \
          -Csymbol-mangling-version=v0 --crate-type=cdylib -Clto=thin \
          -Ccodegen-units=6 -Csave-temps -Clinker=true -Ldependency="$deps" \
          --extern tikv_jemallocator="$jem" --extern types=../typed/libtypes.rlib probe.rs
    )
done
