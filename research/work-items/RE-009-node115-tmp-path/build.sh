#!/usr/bin/env bash
# Build the base::fu probe workspace. Usage: build.sh OUT_DIR (prints the deps directory match.py reads).
# FU_WORKSPACE overrides the workspace, for controls.py.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
export RUSTFLAGS="-C save-temps"
CARGO_TARGET_DIR=$out cargo +1.95.0 build --locked --release --manifest-path "${FU_WORKSPACE:-$here}/Cargo.toml" >&2
echo "$out/release/deps"
