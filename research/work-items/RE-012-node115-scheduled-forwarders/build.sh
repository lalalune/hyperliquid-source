#!/usr/bin/env bash
# Run from the repository root. Use two fresh outputs for the comparison.
set -euo pipefail
p=research/work-items/RE-012-node115-scheduled-forwarders
out=work/runtime-gossip-115/${1:?build directory name}
mkdir -p "$out"
cp "$p/../RE-012-node115-gossip-verify-peer/probe.toml" "$out/Cargo.toml"
cp "$p/../RE-012-node115-gossip-verify-peer/probe.lock" "$out/Cargo.lock"
cp "$p/driver.rs" "$out/"
cargo +1.95.0 rustc --locked --offline --release --manifest-path "$out/Cargo.toml" -- -Csave-temps
sha256sum "$out/target/release/verify-peer"
