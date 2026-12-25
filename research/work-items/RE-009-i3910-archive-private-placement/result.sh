#!/usr/bin/env bash
# Same build, but pass the two Results through without early propagation.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
build=$(cd "${1:?compiled directory}" && pwd)
out="$build/ctl_result"
mkdir "$out"
d="$build/deps/release/deps"
flags=(+1.95.0 --edition 2021 -Copt-level=3 -Coverflow-checks=yes
       -Ccodegen-units=8 -Clto=thin -Cllvm-args=-threads=1 -L "dependency=$d")
for pkg in rocksdb tikv_jemallocator rmp_serde serde chrono; do
    paths=("$d"/lib$pkg-*.rlib)
    test "${#paths[@]}" = 1
    flags+=(--extern "$pkg=${paths[0]}")
done
rustc "${flags[@]}" --extern "table=$build/libtable.rlib" --cfg ctl_result \
    --crate-type=staticlib --crate-name=probe "$here/archive.rs" -o "$out/probe.a"
(cd "$out"
    mapfile -t names < <(ar t probe.a |grep -E '^probe\.probe\..*rcgu.o$')
    test "${#names[@]}" -gt 0
    ar x probe.a "${names[@]}"
    rm probe.a
    nm -SC *.o | grep ' [Tt] store$')
