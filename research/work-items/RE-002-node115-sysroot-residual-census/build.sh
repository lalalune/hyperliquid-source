#!/usr/bin/env bash
# Clean-build sysroot-residual harnesses into work/rsc/<name>/target.
# Usage: build.sh [harness ...]   (default: every harnesses/*/HARNESS.json)
# A clean build is required: census.py reads every post-ThinLTO bin-link
# object in deps/, so objects left over from an earlier source revision would
# be matched as if they were current.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
if [ "$#" -eq 0 ]; then
  set -- $(cd "$here/harnesses" && ls -d */ | tr -d /)
fi
for h in "$@"; do
  test -f "$here/harnesses/$h/HARNESS.json"
  target="$root/work/rsc/$h/target"
  rm -rf "$target"
  RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_TARGET_DIR="$target" \
    CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}" nice -n 10 \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$here/harnesses/$h/Cargo.toml"
done
