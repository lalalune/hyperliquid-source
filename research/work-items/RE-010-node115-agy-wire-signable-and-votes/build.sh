#!/usr/bin/env bash
# Offline ThinLTO build for RE-010-node115-agy-wire-signable-and-votes.
# Usage: build.sh OUT_DIR
set -euo pipefail
out=$(realpath -m "${1:?output directory under work/}")
p=$(realpath "$(dirname "$0")")
rm -rf "$out" && mkdir -p "$out/rmp_sig" "$out/abci_ord"

# 1. rmp_sig (0x36aa9a0, 0x3c267e0)
CARGO_TARGET_DIR="$out/rmp_sig_t" RUSTFLAGS="-C save-temps" \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$p/rmp_sig/Cargo.toml" --quiet
for o in "$out/rmp_sig_t/x86_64-unknown-linux-gnu/release/deps"/rmp_sig_probe-*.rcgu.o; do
    if [[ $o != *no-opt* ]]; then cp "$o" "$out/rmp_sig/"; fi
done

# 2. abci_order extend (0x3d98140)
d="$out/rmp_sig_t/x86_64-unknown-linux-gnu/release/deps"
jem=("$d"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu \
    -Ldependency="$d" -Ldependency="$out/rmp_sig_t/release/deps" \
    --extern "tikv_jemallocator=${jem[0]}" \
    -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=3 -Csave-temps -Clinker=true \
    -Awarnings --out-dir "$out/abci_ord" \
    research/work-items/RE-009-node115-abci-order-encoding/probe.rs
find "$out/abci_ord" -name "*.bc" -delete
