#!/usr/bin/env bash
# RE-001 #3914. Capture the fmt bodies, including generated Debug vtable methods.
set -euo pipefail
p=$(dirname "$(realpath "$0")")
d=$(realpath "$1")
cd "$p/../../.."
export KEEP="$d/format.objects" CARGO_TARGET_DIR="$d/format-target" CARGO_INCREMENTAL=0
mkdir "$KEEP"
export RUSTFLAGS="-Clinker=$PWD/research/work-items/RE-001-node115-five-record-names/keep.sh --cap-lints allow --remap-path-prefix=$HOME=~"
cargo +1.95.0 rustc --config profile.release.package.chrono.codegen-units=1 --manifest-path "$p/debug/Cargo.toml" --target x86_64-unknown-linux-gnu --offline --locked --release -j3 -- -Ccodegen-units=2
