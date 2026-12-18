#!/usr/bin/env bash
# Run at repository root with a new directory under work/.
set -euo pipefail
out=${1:?output directory}
mkdir "$out"
cp "$(dirname "$0")"/{probe,rowerror}.rs "$out/"
sed '/^use std::io/,$d' research/work-items/RE-009-node115-abci-root-node-drop/probe.rs >"$out/allocator.rs"
cd "$out"
rustc +1.95.0 -Vv
ar --version | head -1
build() {
    mkdir "$1"
    rustc +1.95.0 --edition=2021 --crate-type=staticlib -Copt-level=3 -Coverflow-checks=yes \
        -Ccodegen-units=4 -Clto=thin --target=x86_64-unknown-linux-gnu probe.rs -o "$1/libprobe.a"
    (cd "$1"
     mapfile -t members < <(ar t libprobe.a | grep '^libprobe\.probe\..*\.rcgu\.o$')
     test "${#members[@]}" -gt 0
     ar x libprobe.a "${members[@]}")
}
build split
sed -i 's/unsafe { release_error(\&mut \*self.0) }/unsafe { ManuallyDrop::drop(\&mut self.0) }/;s/use rowerror::{release_error, Error};/use rowerror::Error;/' probe.rs
build local
