set -eu
cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --target-dir "$1" --manifest-path research/work-items/RE-011-node115-evm-block-writers/harness/l/Cargo.toml -j4
