set -eu
p=research/work-items/RE-001-i11390-p03-l70-slice-drop
t=${1:?target directory}
rustc +1.95.0 -V
grep -c "registry+" $p/harness/Cargo.lock || true
RUSTFLAGS=-Csave-temps cargo +1.95.0 build --profile cgu8 --bin slice --offline --locked --manifest-path $p/harness/Cargo.toml --target-dir "$t" 2>&1 | tail -1
python3 -B $p/packet.py --verify "$t/cgu8/deps"
