#!/usr/bin/env bash
# Run from the repository root with a fresh work directory argument.
set -eu
d=research/work-items/RE-001-node115-abci-leaf-forwarders
mkdir "$1"
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
cargo +1.95.0 build --locked --offline --release -j4 --manifest-path \
    research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness/Cargo.toml \
    -p blake3 -p tikv-jemallocator --target-dir "$1/blake3"
cargo +1.95.0 build --locked --offline --release -j4 --manifest-path \
    research/work-items/RE-002-node115-iso-calendar-date/reference/Cargo.toml \
    -p chrono --target-dir "$1/chrono"
b=$1/blake3/release
c=$1/chrono/release
r=(rustc +1.95.0 --edition=2021 --crate-type=lib -Copt-level=3 -Coverflow-checks=yes
    -Ccodegen-units=1 -L "dependency=$b/deps" -L "dependency=$c/deps" --out-dir "$1")
"${r[@]}" --extern "blake3=$b/libblake3.rlib" --extern "chrono=$c/libchrono.rlib" --crate-name leaves "$d/writers.rs"
"${r[@]}" --extern "blake3=$b/libblake3.rlib" --extern "tikv_jemallocator=$b/libtikv_jemallocator.rlib" "$d/constructor.rs"
"${r[@]}" --emit=obj --extern "leaves=$1/libleaves.rlib" --extern "constructor=$1/libconstructor.rlib" "$d/forward.rs"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0 \
    -Ccodegen-units=16 -Clinker=true -Csave-temps -Clto=thin -L "dependency=$b/deps" \
    --extern "blake3=$b/libblake3.rlib" --extern "tikv_jemallocator=$b/libtikv_jemallocator.rlib" \
    "$d/clock.rs" --out-dir "$1"
