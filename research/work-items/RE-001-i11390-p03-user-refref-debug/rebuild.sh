set -eu
p=research/work-items/RE-001-i11390-p03-user-refref-debug
t=${1:?new target directory}
rustc +1.95.0 -V
mkdir "$t"
cp -r $p/harness/Cargo.toml $p/harness/Cargo.lock $p/harness/src $p/harness/uaddr "$t/"
(cd "$t" && RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --target-dir "$t/target" 2>&1 | tail -1)
python3 -B $p/packet.py --packet $p --verify "$t/target/release/deps"
