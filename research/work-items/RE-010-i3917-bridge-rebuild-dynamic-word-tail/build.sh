#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-010-i3917-bridge-rebuild-dynamic-word-tail
prior=research/work-items/RE-010-i3917-bridge-rebuild-word-collector
build=work/worker32/dynamic-word-tail
mkdir -p "$build"
rustc +1.95.0 -Vv
rustc +1.95.0 --edition=2021 --crate-name bridge_allocator --crate-type rlib -Copt-level=3 -Cembed-bitcode=yes "$prior/allocator.rs" -o "$build/libbridge_allocator.rlib"
rustc +1.95.0 --edition=2021 --crate-name bridge_tail --crate-type rlib -Copt-level=3 -Coverflow-checks=yes -Cembed-bitcode=yes "$p/implementation.rs" -o "$build/libbridge_tail.rlib"
for n in 1 2; do
 mkdir -p "$build/$n"
 rustc +1.95.0 --edition=2021 --crate-type cdylib --crate-name bridge_tail_context -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps --extern "bridge_allocator=$build/libbridge_allocator.rlib" --extern "bridge_tail=$build/libbridge_tail.rlib" --out-dir "$build/$n" "$p/driver.rs"
done
