#!/bin/bash
set -eu
p=$(dirname "$0")
d=work/quantity-115/${1:?fresh run}
test ! -e "$d"
mkdir -p "$d/src"
cp "$p"/Cargo.{toml,lock} "$d"
cp "$p/main.rs" "$d/src"
writer=research/work-items/RE-002-i3929-json-bounded-seq-p10/harness/src/main.rs
{
    echo 'use std::io;'
    sed -n '/^\/\/\/ Copy/,/^\/\/\/ Out-of-line/{ /^\/\/\/ Out-of-line/!p; }' "$writer"
} >"$d/src/lib.rs"
export RUSTFLAGS="-Csave-temps --remap-path-prefix=$PWD=/src"
for mode in full jem low plain; do
    if [[ $mode == jem ]]; then
        cp research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs "$d/src/"
        printf 'mod jem_abi;\n#[global_allocator]\nstatic ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;\n' >>"$d/src/main.rs"
    fi
    threshold=225
    if [[ $mode == low ]]; then threshold=100; fi
    if [[ $mode == plain ]]; then sed -i 's/"raw_value", //' "$d/Cargo.toml"; fi
    cargo +1.95.0 rustc --manifest-path "$d/Cargo.toml" --bin access_json --release --locked --offline -j5 -- -Cllvm-args=-inline-threshold=$threshold
    mkdir "$d/$mode"
    mv "$d"/target/release/deps/access_json-*.access_json.*.rcgu.o "$d/$mode/"
done
cp "$p/Cargo.toml" "$d"
cp "$p/actual.lock" "$d/Cargo.lock"
cp "$p/main.rs" "$d/src"
sed -i '/^itoa =/a tikv-jemallocator = "=0.6.0"' "$d/Cargo.toml"
printf '\n#[global_allocator]\nstatic ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n' >>"$d/src/main.rs"
cargo +1.95.0 rustc --manifest-path "$d/Cargo.toml" --bin access_json --release --locked --offline -j5 -- -Cllvm-args=-inline-threshold=225
mkdir "$d/actual"
mv "$d"/target/release/deps/access_json-*.access_json.*.rcgu.o "$d/actual/"
