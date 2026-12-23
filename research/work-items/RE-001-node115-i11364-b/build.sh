#!/bin/bash
set -eu
out=$1
python3 -B research/work-items/RE-001-foundation-key-json/stage.py "$out/src"
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
 cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
 --manifest-path "$out/src/Cargo.toml" --target-dir "$out/build" >"$out/build.log" 2>&1 || { tail -20 "$out/build.log"; exit 1; }
