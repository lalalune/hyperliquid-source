set -eu
p=research/work-items/RE-001-i11390-p03-ipref-set-debug-entries
t=${1:?target directory}
rustc +1.95.0 -V
grep -c "registry+" $p/harness/Cargo.lock || true
CARGO_HOME=$(mktemp -d) RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --manifest-path $p/harness/Cargo.toml --target-dir "$t" 2>&1 | tail -1
python3 -B $p/packet.py --verify "$t/release/deps"
