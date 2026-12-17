set -eu
p=$(dirname "$0")
rustc -V
cargo -V
readelf --version | head -1
python3 -V
CARGO_TARGET_DIR=work/i3923collect/target cargo build --manifest-path "$p/Cargo.toml" --offline --locked --release -j4
python3 -B "$p/verify.py"
cd src/node115-digest-vote-admission
cargo test --offline --locked --test history
cargo test --offline --locked --release --test history
cargo clippy --locked --offline --all-targets -- -D warnings
