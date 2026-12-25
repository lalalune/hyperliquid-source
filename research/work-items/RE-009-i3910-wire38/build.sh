#!/usr/bin/env bash
# Run from the repository root, passing a private target directory.
set -euo pipefail
dest=${1:?output directory}
h=research/work-items/RE-011-node115-evm-block-node-176cc20/harness
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
unset RUSTFLAGS
rustc +1.95.0 -vV
cargo +1.95.0 -V
cargo +1.95.0 rustc --release --offline --locked -j1 --manifest-path "$h/Cargo.toml" \
    --target-dir "$dest" --bin evm_block_node_176cc20 -- -Csave-temps
python3 -B "$(dirname "$0")/capture.py" "$dest/release/deps"
