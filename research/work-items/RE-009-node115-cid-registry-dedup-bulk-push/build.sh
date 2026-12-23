#!/usr/bin/env bash
# Build the lto/ crate of RE-001-i3917-bridge-arbitrum-contract-registry (unchanged) with rustc 1.95.0,
# v0 symbol mangling and save-temps, as that packet's verify.py does. Usage: build.sh OUT_DIR
# (prints the deps directory match.py reads). EXTRA_CGU overrides codegen-units (negative control).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
crate="$here/../RE-001-i3917-bridge-arbitrum-contract-registry/lto"
out=$(mkdir -p "$1" && cd "$1" && pwd)
rm -f "$out"/release/deps/*.o
touch "$crate/lib.rs"
if [ -n "${EXTRA_CGU:-}" ]; then export CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$EXTRA_CGU"; fi
RUSTFLAGS="-C symbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --release --locked \
  --manifest-path "$crate/Cargo.toml" --target-dir "$out" --bin arbmain -- -C save-temps >&2
echo "$out/release/deps"
