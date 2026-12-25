set -eu
p=research/work-items/RE-001-i11390-p03-alloy-address-ref-debug
t=${1:?new target directory}
rustc +1.95.0 -V
mkdir "$t"
cp -r $p/harness/Cargo.toml $p/harness/Cargo.lock $p/harness/src "$t/"
(cd "$t" && cargo +1.95.0 vendor --locked z_vendor > vendor.log 2>&1 && mkdir .cargo && printf "[source.crates-io]\nreplace-with = \"v\"\n[source.v]\ndirectory = \"z_vendor\"\n" > .cargo/config.toml)
(cd "$t" && RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --target-dir "$t/target" 2>&1 | tail -1)
python3 -B $p/packet.py --packet $p --verify "$t/target/release/deps"
