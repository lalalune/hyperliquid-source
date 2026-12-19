set -eu
p=research/work-items/RE-002-node115-vec-push-standins
out=${1:?output dir}
echo "$ cargo +1.95.0 build --locked --release, RUSTFLAGS=-C save-temps"
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR=$out cargo +1.95.0 build -q -j4 --locked --release --target x86_64-unknown-linux-gnu --manifest-path $p/harness/Cargo.toml 2>/dev/null
nm -S $out/x86_64-unknown-linux-gnu/release/vps | grep -E "_ZN3vps2(p|q)1"
echo "$ python3 $p/census.py --generate $out"
python3 $p/census.py --generate $out
