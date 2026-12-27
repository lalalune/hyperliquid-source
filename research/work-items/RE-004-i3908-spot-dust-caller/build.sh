#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build authored source. The bin target stops before the system linker.
set -euo pipefail
q=$(dirname "$0")
out=$(realpath -m "${1:?supply a fresh output directory}")
mkdir -p "$(dirname "$out")"
mkdir "$out"
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 CARGO_TARGET_DIR="$out/target"
rustc +1.95.0 -vV
cargo +1.95.0 -V
c++filt --version | head -1
python3 --version
m=(--locked --offline --manifest-path "$q/harness/Cargo.toml")
cargo +1.95.0 test "${m[@]}" --lib
sysroot=$(rustc +1.95.0 --print sysroot)
commit=$(rustc +1.95.0 -vV | awk '/^commit-hash:/ {print $2}')
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix=$sysroot/lib/rustlib/src/rust=/rustc/$commit"
for units in 6 10 24 5; do
    echo "release ThinLTO codegen units $units"
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$units
    cargo +1.95.0 rustc "${m[@]}" --release --bin filter -- -Clinker=true
    dest="$out/g$units"
    deps="$CARGO_TARGET_DIR/release/deps"
    mkdir "$dest"
    mv "$deps"/filter-*.rcgu.o.rcgu.o "$dest/"
    find "$deps" -type f -name 'filter-*' -delete
done
