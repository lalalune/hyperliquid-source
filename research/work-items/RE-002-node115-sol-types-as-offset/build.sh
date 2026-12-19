set -eu
p=research/work-items/RE-002-node115-sol-types-as-offset
out=${1:?output dir}
export RUSTFLAGS="-C save-temps"
echo "$ cargo +1.95.0 build --locked --release (harness, const-hex 1.14.1)"
CARGO_TARGET_DIR=$out/a cargo +1.95.0 build -q -j4 --locked --release --target x86_64-unknown-linux-gnu --manifest-path $p/harness/Cargo.toml
nm -S $out/a/x86_64-unknown-linux-gnu/release/solas | grep -E "as_offset|type_check_fail"
echo "$ python3 $p/census.py --generate $out/a"
python3 $p/census.py --generate $out/a
echo "control: same harness with const-hex 1.20.0 (type_check_fail not inlined)"
mkdir -p $out/b && cp -r $p/harness/src $p/harness/Cargo.toml $p/harness/Cargo.lock $out/b/
sed -i "s/=1.14.1/=1.20.0/" $out/b/Cargo.toml
CARGO_TARGET_DIR=$out/b/t cargo +1.95.0 build -q -j4 --release --target x86_64-unknown-linux-gnu --manifest-path $out/b/Cargo.toml
nm -S $out/b/t/x86_64-unknown-linux-gnu/release/solas | grep -E "as_offset|type_check_fail"
