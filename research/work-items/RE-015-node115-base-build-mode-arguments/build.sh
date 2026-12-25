#!/usr/bin/env bash
# Build the build_mode argument-summary harness with rustc 1.95.0 (ThinLTO, --emit-relocs).
# Usage: build.sh OUT_DIR [VARIANT.rs]   (writes only below OUT_DIR; VARIANT replaces base/src/build_mode.rs in a copy;
# BASE_CGU=N in the environment sets codegen-units for the base crate, default 16;
# EXTRA_RUSTFLAGS is appended to RUSTFLAGS, default empty)
set -eu
out=$(mkdir -p "$1" && cd "$1" && pwd)
src=$(cd "$(dirname "$0")/harness" && pwd)
rm -rf "$out/harness"
cp -r "$src" "$out/harness"
if [ $# -ge 2 ]; then cp "$2" "$out/harness/base/src/build_mode.rs"; fi
sed -i "s/^codegen-units = 16/codegen-units = ${BASE_CGU:-16}/" "$out/harness/Cargo.toml"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/target" RUSTFLAGS="-C link-arg=-Wl,--emit-relocs ${EXTRA_RUSTFLAGS:-}" \
    cargo +1.95.0 build --release --offline --locked -q --manifest-path "$out/harness/Cargo.toml"
echo "$out/target/release/build_mode_app"
