set -eu
p=research/work-items/RE-002-node115-anyhow-tryfromint
out=${1:?output dir}
echo "$ cargo +1.95.0 build --locked --release, RUSTFLAGS=-C save-temps"
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR=$out cargo +1.95.0 build -q -j4 --locked --release --target x86_64-unknown-linux-gnu --manifest-path $p/harness/Cargo.toml 2>/dev/null
echo "$ run harness, own build: prints TypeId of TryFromIntError"
$out/x86_64-unknown-linux-gnu/release/ahtfi
nm -S $out/x86_64-unknown-linux-gnu/release/ahtfi | grep -E "anyhow5error.*(construct|4from|object_downcast|object_drop)|Option.LT.std..backtrace"
echo "$ python3 $p/census.py --generate $out"
python3 $p/census.py --generate $out
