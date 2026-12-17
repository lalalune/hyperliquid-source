#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
packet=research/work-items/RE-009-i3910-b-root-dispatch
out=${1:-work/storage-b/rebuilt}
export CC=gcc-13 RUSTFLAGS="-C link-arg=-Wl,--emit-relocs --remap-path-prefix=$PWD=."
cargo +1.95.0 build --release --offline --locked --manifest-path "$packet/Cargo.toml" --target-dir "$out" -j 6
sha256sum "$out/release/storage-parallel"
python3 -B "$packet/verify.py" --elf "$out/release/storage-parallel"
