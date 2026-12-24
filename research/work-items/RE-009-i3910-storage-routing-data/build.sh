#!/bin/bash
set -euo pipefail
p=research/work-items/RE-009-node115-db-shard-guards
mkdir "$1"
out=$(realpath "$1")
RUSTFLAGS='-C save-temps' CARGO_TARGET_DIR="$out" cargo +1.95.0 build --jobs 4 \
    --release --offline --locked --manifest-path "$p/Cargo.toml"
d="$out/release/deps"
libs=("$d"/libnode115_db-*.rlib)
test "${#libs[@]}" = 1
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --crate-type=lib \
    --emit=obj --extern node115_db="${libs[0]}" -L dependency="$d" \
    "$(dirname "$0")/prefix.rs" -o "$out/prefix.o"
rustc +1.95.0 --edition=2021 -Copt-level=3 -Csymbol-mangling-version=v0 --crate-type rlib \
    research/work-items/RE-005-node115-storage-snapshot-fold/harness/jem_shim.rs -o "$out/libjem_shim.rlib"
rustc +1.95.0 --edition=2018 -Copt-level=3 -Coverflow-checks=yes --crate-name anyhow \
    --crate-type rlib --cfg std_backtrace --cfg 'feature="std"' src/node115-base/vendor/anyhow-1.0.86/src/lib.rs \
    -o "$out/libanyhow.rlib"
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=2 \
    -Clto=thin -Csave-temps -Clinker=true --extern jem_shim="$out/libjem_shim.rlib" --extern anyhow="$out/libanyhow.rlib" \
    "$(dirname "$0")/unwrap.rs" -o "$out/writer"
