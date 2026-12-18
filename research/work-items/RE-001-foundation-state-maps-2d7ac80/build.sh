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
units=16
case "$1" in
    members|control)
        cat "$(dirname "$0")/model.rs" >>"$d/pairs/src/lib.rs"
        cp "$(dirname "$0")/models.rs" "$d/"
        if [[ $1 == members ]]; then
            cat "$(dirname "$0")/keep.rs" >>"$d/src/main.rs"
            sed -i "/^            keep();/a\            black_box((pull_member as *const (), pop_member as *const ()));" "$d/src/main.rs"
        fi
        ;;
    wide|four)
        cat research/work-items/RE-001-foundation-empty-2de2820/never.rs >>"$d/pairs/src/lib.rs"
        echo 'models! { m_0: Never, [u64; 9]; m_1: Never, [u64; 8]; m_2: (), [u64; 9]; }' >"$d/models.rs"
        if [[ $1 == four ]]; then units=4; fi
        ;;
    *) exit 2 ;;
esac
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units
cargo +1.95.0 rustc --manifest-path "$d/Cargo.toml" --target x86_64-unknown-linux-gnu --target-dir "$d/out" --offline --locked -j 3 --release --features=drop_by_reference -- -Csave-temps -Clinker=true
