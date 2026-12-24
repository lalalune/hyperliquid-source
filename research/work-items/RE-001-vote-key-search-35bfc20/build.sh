#!/bin/bash
# From the repository root: compile the probe into work/$1. The program is never run.
set -euo pipefail
p=$(dirname "$0")
out=$PWD/work/${1:?new directory name}
mkdir "$out"
rustc +1.95.0 -Vv
for name in main control; do
    CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/$name" RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0" \
        cargo +1.95.0 build --release --locked --offline --manifest-path "$p/Cargo.toml" \
        $([ $name = control ] && echo --features control)
done
