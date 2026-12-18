#!/bin/bash
set -eu
src=research/work-items/RE-001-node115-foundation-small-map-json-wave4
d=$1
shift
mkdir -p "$d"/{src,pairs/src}
cp "$src"/{Cargo.toml,Cargo.lock} "$d/"
cp "$src"/pairs/Cargo.toml "$d/pairs/"
cp "$src"/pairs/src/lib.rs "$d/pairs/src/"
# Use the layout-aware allocator model also for the dynamic io::Error drop.
sed '/^extern "C" {/,/^static ALLOCATOR:/d; /use std::{alloc::/s/alloc::{GlobalAlloc, Layout}, //' "$src/src/main.rs" >"$d/src/main.rs"
cat research/work-items/RE-001-foundation-entry-2dba5e0/allocator.rs >>"$d/src/main.rs"
sed -i "s|\.\./RE-002-node115-elf-json-small-map|$PWD/research/work-items/RE-002-node115-elf-json-small-map|;s|\.\./\.\./\.\./src/node-runtime|$PWD/src/node-runtime|" "$d/Cargo.toml"
sed -i "s|\.\./\.\./RE-002-node115-elf-json-small-map|$PWD/research/work-items/RE-002-node115-elf-json-small-map|" "$d/pairs/Cargo.toml"
if [[ ${1:-} == reader ]]; then
    shift
    cat "$(dirname "$0")/never.rs" >>"$d/pairs/src/lib.rs"
    echo 'models! { m_0: Never, (); m_1: Never, Never; m_2: (), Never; }' >"$d/models.rs"
    units=16
else
    units=4
    echo 'models! { m_0: (), (); m_1: (), u8; m_2: u64, u64; }' >"$d/models.rs"
fi
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units
cargo +1.95.0 rustc --manifest-path "$d/Cargo.toml" --target x86_64-unknown-linux-gnu --target-dir "$d/out" --offline --locked -j 3 --release "$@" -- -Csave-temps -Clinker=true
