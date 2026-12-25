#!/usr/bin/env bash
# Build the clean-room profiled-mutex model (word snapshot 0x4fbc7e0; also peers and delay schedule) and copy its binary to OUT/hl.
# Usage: bash build.sh OUT   (rustc 1.95.0; every crate resolves offline from vendored copies under src/)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mkdir -p "$1" && cd "$1" && pwd)
rustc +1.95.0 --version
(cd "$here/model" && CARGO_TARGET_DIR="$out/target" RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Zshare-generics=no" cargo +1.95.0 build --release --offline --locked -q)
cp "$out/target/release/hl" "$out/hl"
