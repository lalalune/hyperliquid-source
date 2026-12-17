#!/usr/bin/env bash
# From the repository root, link the probe without executing it.
set -euo pipefail
p=research/work-items/RE-012-i3911-b-forward
mkdir -p work
out=$(mktemp -d "$PWD/work/forward.XXXXXX")
echo "$out"
export CARGO_HOME="$out/home" CARGO_TARGET_DIR="$out/build"
export RUSTFLAGS="--remap-path-prefix=$PWD=."
cargo +1.95.0 rustc --offline --locked --release --manifest-path "$p/Cargo.toml" -- \
    -Ccodegen-units=1 -Clink-arg=-Wl,--emit-relocs
python3 -B "$p/verify.py" "$CARGO_TARGET_DIR/release/heap-poll"
