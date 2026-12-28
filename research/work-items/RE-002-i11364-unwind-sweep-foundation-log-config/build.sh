#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(realpath "${1:?expected fresh output directory}")
mkdir -p "$out"
mkdir "$out/scratch"
export TMPDIR="$out" RUSTFLAGS='-C save-temps'
cargo +1.95.0 build --release --offline --locked -j4 --manifest-path "$here/Cargo.toml" --target-dir "$out/build"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 cargo +1.95.0 build --release --offline --locked -j4 --manifest-path "$here/../RE-001-node115-foundation-log-stream-path/harness/Cargo.toml" --target-dir "$out/log"
(cd "$out/scratch" && "$out/build/release/log-config-probe") > "$out/trace.txt"
