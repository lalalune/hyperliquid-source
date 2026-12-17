#!/usr/bin/env bash
# Build the clean-room model and copy its binary to OUT/hl.
# Usage: bash build.sh OUT   (rustc 1.95.0; crates resolve offline from the vendored copies under src/)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rustc +1.95.0 --version
(cd "$here/model" && RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Zshare-generics=no" CARGO_TARGET_DIR="$out/target" cargo +1.95.0 build --release --offline --locked -q)
cp "$out/target/release/hl" "$out/hl"
