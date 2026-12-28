#!/usr/bin/env bash
# Offline builds of the two existing JSON map probes. No reader runs.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
mkdir "$1"
out=$(realpath "$1")
cd "$root"
p=research/work-items
rustc +1.95.0 -Vv
python3 -B "$p/RE-001-foundation-map-json/stage.py" "$out/date"
export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0"
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 cargo +1.95.0 rustc --release --offline --locked \
    --target x86_64-unknown-linux-gnu --manifest-path "$out/date/b/Cargo.toml" \
    --target-dir "$out/date90" -- -Cllvm-args=-inline-threshold=90
cargo +1.95.0 build -j4 --release --offline --locked --features second \
    --manifest-path "$p/RE-001-node115-p06-l1map-readers/harness/Cargo.toml" --target-dir "$out/two"
