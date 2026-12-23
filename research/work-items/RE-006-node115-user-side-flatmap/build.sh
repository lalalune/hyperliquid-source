#!/usr/bin/env bash
# Build crate/ (user-side FlatMap model) with rustc 1.95.0 and save-temps. Usage: build.sh OUT_DIR
# (prints the deps directory match.py reads). EXTRA_CGU overrides codegen-units (negative control).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
crate="$here/crate"
root=$(cd "$here/../../.." && pwd)
# The node was built from z_vendor/indexmap; remap the vendored copy so the panic Location file text matches.
remap="--remap-path-prefix=$root/src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0=/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap"
out=$(mkdir -p "$1" && cd "$1" && pwd)
rm -f "$out"/release/deps/*.o
touch "$crate/src/lib.rs"
if [ -n "${EXTRA_CGU:-}" ]; then export CARGO_PROFILE_RELEASE_CODEGEN_UNITS="$EXTRA_CGU"; fi
RUSTFLAGS="$remap" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --release --locked --offline \
  --manifest-path "$crate/Cargo.toml" --target-dir "$out" --lib -- -C save-temps >&2
echo "$out/release/deps"
