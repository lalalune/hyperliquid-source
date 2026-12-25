#!/usr/bin/env bash
# MIT. Run with an isolated output path. Only the source test harness runs.
set -euo pipefail
out=$(mkdir -p "$1" && cd "$1" && pwd)
cd "$(dirname "$0")"
export CARGO_TARGET_DIR="$out/deps" CARGO_BUILD_JOBS=2
cargo +1.95.0 build --quiet -j2 --locked --offline --release --lib
deps=$CARGO_TARGET_DIR/release/deps
jem=("$deps"/libtikv_jemallocator-*.rlib)
native=("$CARGO_TARGET_DIR"/release/build/tikv-jemalloc-sys-*/out/lib)
weights=(-Cllvm-args=-likely-branch-weight=3)
if [[ "${2:-}" = baseline ]]; then weights=(); fi
flags=(rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16
   -Crelocation-model=pie -Csymbol-mangling-version=v0 -Cllvm-args=-threads=2
   "${weights[@]}"
   -L dependency="$deps" -L native="$native"
   --extern tikv_jemallocator="$jem" --out-dir "$out")
"${flags[@]}" --crate-name=crossed_fmt --crate-type=rlib lib.rs
"${flags[@]}" --crate-name=crossed --crate-type=bin -Clto=thin -Csave-temps -Clink-arg=-Wl,--emit-relocs --extern crossed_fmt="$out/libcrossed_fmt.rlib" main.rs
