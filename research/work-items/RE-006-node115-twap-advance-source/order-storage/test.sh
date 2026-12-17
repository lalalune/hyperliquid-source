set -eu
p=src/node115-twap-advance/Cargo.toml
cargo test --offline --locked --manifest-path "$p"
cargo test --offline --locked --release --manifest-path "$p"
cargo clippy --offline --locked --all-targets --manifest-path "$p" -- -D warnings
cargo fmt --manifest-path "$p" -- --check
cargo test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml
python3 research/work-items/RE-006-node115-twap-advance-source/verify.py
python3 research/work-items/RE-006-node115-twap-advance-source/reference.py
