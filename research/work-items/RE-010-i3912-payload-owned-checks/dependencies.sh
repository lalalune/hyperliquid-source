#!/usr/bin/env bash
# Reuse the locked domain-proof dependency build with the #115 target triple.
set -eu
base=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
CARGO_TARGET_DIR="$PWD/work/action-wire-115/domain-proof/target" RUSTFLAGS='-C save-temps' \
    cargo +1.95.0 build --manifest-path "$base/Cargo.toml" --offline --locked \
    --target x86_64-unknown-linux-gnu --release -p ethers-core -p tikv-jemallocator -p anyhow
