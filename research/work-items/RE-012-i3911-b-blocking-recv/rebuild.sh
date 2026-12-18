#!/usr/bin/env bash
# Link only. No driver, node or visor execution.
set -euo pipefail
p=research/work-items/RE-012-i3911-b-blocking-recv
mkdir -p work
out=$(mktemp -d "$PWD/work/blocking-recv.XXXXXX")
echo "$out"
export CARGO_HOME="$out/home" CARGO_TARGET_DIR="$out/build"
export RUSTFLAGS="--remap-path-prefix=$PWD=."
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$p/Cargo.toml" -- \
    -Csave-temps -Ccodegen-units=1 -Clink-arg=-Wl,--emit-relocs
python3 -B "$p/verify.py" "$CARGO_TARGET_DIR/release"
