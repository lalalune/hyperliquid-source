set -eu
p=research/work-items/RE-001-i11390-p03-l1map-debug-map-rows
t=${1:?target directory}
rustc +1.95.0 -V
for h in a b; do
CARGO_HOME=$(mktemp -d) RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --manifest-path $p/harness-$h/Cargo.toml --target-dir "$t" 2>&1 | tail -1
done
python3 -B $p/packet.py --packet $p --verify "$t/release/deps"
