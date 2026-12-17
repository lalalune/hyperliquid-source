#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-010-i3917-bridge-rebuild-word-collector
build=work/worker32/collector
mkdir -p "$build"
rustc +1.95.0 --version
rustc +1.95.0 --edition=2021 --crate-name bridge_allocator --crate-type rlib -Copt-level=3 -Cembed-bitcode=yes "$p/allocator.rs" -o "$build/libbridge_allocator.rlib"
for n in 1 2; do
 mkdir -p "$build/$n"
 rustc +1.95.0 --edition=2021 --crate-type cdylib --crate-name bridge_word_collector -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps --extern "bridge_allocator=$build/libbridge_allocator.rlib" --out-dir "$build/$n" "$p/collector.rs"
done
