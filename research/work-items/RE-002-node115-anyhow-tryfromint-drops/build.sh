set -eu
p=research/work-items/RE-002-node115-anyhow-tryfromint-drops
out=${1:?output dir}
echo "$ cargo +1.95.0 build --locked --release (no --target), RUSTFLAGS=-C save-temps -C codegen-units=4"
RUSTFLAGS="-C save-temps -C codegen-units=4" CARGO_TARGET_DIR=$out/main cargo +1.95.0 build -q -j4 --locked --release --manifest-path $p/harness/Cargo.toml 2>/dev/null
echo "$ control: same build with 16 codegen units"
RUSTFLAGS="-C save-temps -C codegen-units=16" CARGO_TARGET_DIR=$out/control cargo +1.95.0 build -q -j4 --locked --release --manifest-path $p/harness/Cargo.toml 2>/dev/null
echo "$ relocation symbols of object_drop in the four-unit build"
for f in $out/main/release/deps/ahtfd-*.rcgu.o; do
  if nm --defined-only $f | grep -q ' T _ZN6anyhow5error11object_drop17h'; then
    objdump -dr $f | awk '/<_ZN6anyhow5error11object_drop17h/,/^$/' | grep R_X86 | awk '{print $2, $3}' | sed 's/[.]llvm[.][0-9]*//'
  fi
done
echo "$ python3 $p/census.py --generate $out"
python3 $p/census.py --generate $out
