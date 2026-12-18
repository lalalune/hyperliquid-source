#!/bin/bash
set -eu
p=$(dirname "$0")
for variant in jem older newer; do
    d=work/legacy-115/"${1:?new build name}-$variant"
    test ! -e "$d"
    mkdir -p "$d/src"
    cp "$p/Cargo.toml" "$d"
    cp "$p/main.rs" "$d/src"
    if [ "$variant" = jem ]; then
        cp "$p/older.lock" "$d/Cargo.lock"
        cp research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs "$d/src/"
        printf "mod jem_abi;\n#[global_allocator]\nstatic ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;\n" >>"$d/src/main.rs"
    else
        cp "$p/$variant.lock" "$d/Cargo.lock"
    fi
    CARGO_TARGET_DIR="$PWD/$d/out" RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src" \
        cargo +1.95.0 build --locked --offline --release -j5 --manifest-path "$d/Cargo.toml"
done
