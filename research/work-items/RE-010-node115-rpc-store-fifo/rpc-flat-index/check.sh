set -e
s=src/node115-rpc-store-fifo
d=research/work-items/RE-010-node115-rpc-store-fifo/rpc-flat-index
python3 -Bu $d/replay.py
cargo fmt --check --manifest-path $s/Cargo.toml
for mode in '' --release;do
cargo test --offline --locked --manifest-path $s/Cargo.toml --target-dir work/i3922grow/tests $mode
done
cargo clippy --offline --locked --manifest-path $s/Cargo.toml --target-dir work/i3922grow/tests --all-targets -- -D warnings
