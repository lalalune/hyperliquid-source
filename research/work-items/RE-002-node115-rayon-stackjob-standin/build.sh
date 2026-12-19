set -eu
p=research/work-items/RE-002-node115-rayon-stackjob-standin
out=${1:?output dir}
echo "$ cargo +1.95.0 build --locked --release (no --target), RUSTFLAGS=-C save-temps -C codegen-units=16"
RUSTFLAGS="-C save-temps -C codegen-units=16" CARGO_TARGET_DIR=$out cargo +1.95.0 build -q -j4 --locked --release --manifest-path $p/harness/Cargo.toml 2>/dev/null
echo "$ run harness, own build"
$out/release/rj
echo "$ python3 $p/census.py --generate $out"
python3 $p/census.py --generate $out
