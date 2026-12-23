set -eu
p=research/work-items/RE-001-i11390-p03-key-tree-guard
t=${1:?target directory}
rustc +1.95.0 -V
CARGO_INCREMENTAL=0 CARGO_HOME=$(mktemp -d) RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --manifest-path $p/harness/Cargo.toml --target-dir "$t" 2>&1 | tail -1
python3 -B $p/packet.py --packet $p --verify "$t/release/deps"
