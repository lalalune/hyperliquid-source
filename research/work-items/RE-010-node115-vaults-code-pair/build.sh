#!/usr/bin/env bash
# MIT. Build offline only. No probe or node execution.
set -euo pipefail
base=research/work-items/RE-001-i3925-vaults-subaccount-modify-cleanup
out=${1:?supply a fresh work directory}
mkdir -p "$out"
test ! -e "$out/harness"
cp -R "$base/harness" "$out/harness"
# Keep both public case mappings live in the same alloc CGU.
sed -i '/fn main() {/a\    std::hint::black_box(std::hint::black_box("A").to_uppercase());' "$out/harness/bin/src/main.rs"
export CARGO_INCREMENTAL=0 RUSTFLAGS='-C save-temps'
cargo +1.95.0 build --release --locked --offline -j1 \
    --target x86_64-unknown-linux-gnu --target-dir "$out/target" \
    --manifest-path "$out/harness/Cargo.toml"
