#!/usr/bin/env bash
# RE-009 #3910. Original Rust builds, retaining post-ThinLTO objects.
set -euo pipefail
p=$(dirname "$0")
mkdir -p "${1:?new output directory required}"
out=$(realpath "$1")
wi=research/work-items
export RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
export RAYON_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
unset CARGO_ENCODED_RUSTFLAGS
rustc +1.95.0 -vV
cargo +1.95.0 -V
args=(--release --locked --offline --target x86_64-unknown-linux-gnu -j1)
export CARGO_TARGET_DIR="$out/assets"
export RUSTFLAGS="-C save-temps"
for profile in RE-004-node115-asset-name-parse RE-004-i3908-p02a-small-readers; do
    cargo +1.95.0 build "${args[@]}" --manifest-path "$wi/$profile/harness/Cargo.toml"
done
export CARGO_TARGET_DIR="$out/orders"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
cargo +1.95.0 build "${args[@]}" --manifest-path "$wi/RE-001-node115-spot-orders-27f5810/Cargo.toml" \
    --config profile.release.package.map_rows.codegen-units=4
# Supplying the dependency directory bypasses the script's parallel cargo invocation.
bash "$wi/RE-001-node115-map-builders-2da6f50/build.sh" "$out/maps" "$CARGO_TARGET_DIR"
