set -eu
p=research/work-items/RE-010-i3912-ordertype-rmp
t=${1:?target directory}
rustc +1.95.0 -V
grep -c "registry+" $p/harness/Cargo.lock || true
CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path $p/harness/Cargo.toml --target-dir "$t" 2>&1 | tail -1
python3 -B $p/packet.py --packet $p --verify "$t/x86_64-unknown-linux-gnu/release/deps"
