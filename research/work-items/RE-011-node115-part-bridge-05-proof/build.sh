#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-011-node115-part-bridge-05-proof
a=research/work-items/RE-010-i3917-bridge-rebuild-word-collector/allocator.rs
s=src/node115-bridge-word-flatten
w=work/b5-proof
mkdir -p "$w"
RUST_TEST_THREADS=1 cargo +1.95.0 test --offline --locked -j2 --target-dir "$w/tests" --manifest-path "$s/Cargo.toml"
sysroot=$(rustc +1.95.0 --print sysroot)
commit=$(rustc +1.95.0 -Vv | awk '/^commit-hash:/ { print $2 }')
r=(rustc +1.95.0 --remap-path-prefix "$sysroot/lib/rustlib/src/rust=/rustc/$commit" --edition 2021 -O --target x86_64-unknown-linux-gnu)
"${r[@]}" --crate-type rlib --crate-name bridge_allocator -Cembed-bitcode=yes "$a" -o "$w/libbridge_allocator.rlib"
"${r[@]}" --crate-type rlib --crate-name probe -Coverflow-checks=yes -Cembed-bitcode=yes "$s/src/lib.rs" -o "$w/libreal.rlib"
"${r[@]}" --crate-type cdylib --crate-name real -Coverflow-checks=yes -Clto=thin -Csave-temps --extern probe="$w/libreal.rlib" --extern bridge_allocator="$w/libbridge_allocator.rlib" --out-dir "$w" "$p/driver.rs"
