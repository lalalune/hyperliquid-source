#!/usr/bin/env bash
# Build the probe with rustc 1.95.0 (thin LTO, codegen-units 16, overflow checks, v0 mangling).
# Usage: build.sh OUT_DIR ; prints the path of the linked binary that compare.py --generate reads. Never run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out \
  cargo +1.95.0 build --offline --release --manifest-path "$here/Cargo.toml" >&2
echo "$out/release/intoiter72"
