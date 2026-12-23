#!/usr/bin/env bash
# Build the probe in harness/ (ethers-core 2.0.14, tikv-jemallocator 0.6.0, rustc 1.95.0, ThinLTO, overflow checks) with
# -C save-temps. The ethers-core and sec1 sources are remapped to the z_vendor paths that #115's panic Locations name.
# Usage: build.sh OUT_DIR (run from the repository root; needs ethers-core-2.0.14 and its locked dependencies in the cargo registry).
set -euo pipefail
here=research/work-items/RE-002-i11390-p01-ethers-pubkey-address
reg=$(dirname "$(cargo +1.95.0 metadata --format-version 1 --manifest-path "$here/harness/Cargo.toml" --offline | python3 -c 'import json,sys; print([p for p in json.load(sys.stdin)["packages"] if p["name"]=="ethers-core"][0]["manifest_path"])')")
reg=$(dirname "$reg")
z=/home/ubuntu/hl/code_Mainnet/z_vendor
rustc +1.95.0 -V
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps --remap-path-prefix=$reg/ethers-core-2.0.14=$z/ethers-core --remap-path-prefix=$reg/sec1-0.7.3=$z/sec1" \
  cargo +1.95.0 build --release --locked --offline --manifest-path "$here/harness/Cargo.toml" --target-dir "$1" >/dev/null 2>&1
