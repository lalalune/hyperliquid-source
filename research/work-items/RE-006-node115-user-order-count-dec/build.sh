#!/usr/bin/env bash
# Build the probe with rustc 1.95.0 (thin LTO, codegen-units 6, overflow checks; see Cargo.toml).
# EDITION=2024 rebuilds a temporary copy with that edition (control). Usage: build.sh OUT_DIR [CGUS] (CGUS overrides codegen-units for a control build; prints the deps directory compare.py reads). The bin links the vendored
# jemalloc and is never run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rm -f "$out"/release/deps/*.o
touch "$here/src/main.rs"
manifest=$here/Cargo.toml
if [[ -n ${EDITION:-} ]]; then
  trap 'rm -rf "$here/.ctl"' EXIT
  mkdir -p "$here/.ctl"; manifest=$here/.ctl/Cargo.toml
  sed -e "s/^edition = .*/edition = \"$EDITION\"/" -e 's#\.\./\.\./\.\./src#../../../../src#' -e 's#"src/main.rs"#"../src/main.rs"#' "$here/Cargo.toml" > "$manifest"
  cp "$here/Cargo.lock" "$here/.ctl/Cargo.lock"
fi
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${2:-6} RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$out cargo +1.95.0 build --offline --locked --release --manifest-path "$manifest" >&2
echo "$out/release/deps"
