set -euo pipefail
root="$REPO"
export CARGO_TARGET_DIR="$PWD/deps"
cargo +1.95.0 build --manifest-path "$root/research/work-items/RE-001-node115-foundation-registration/Cargo.toml" --locked --offline --release -j1
ls deps/release/deps/lib{parking_lot,tikv_jemallocator}-*.rlib
