set -eu
d=$(dirname "$0")
src="$d/../../../src/node115-risk-spot-value"
out=work/re007-spot-value
if [ $# -ge 1 ]; then out=$1; fi
rustc -V
cargo -V
python3 -V
objdump -V | head -1
sha256sum "$src/Cargo.toml" "$src/Cargo.lock" "$src/src/main.rs" "$src/ext/Cargo.toml" "$src/ext/src/lib.rs"
rm -f "$out"/release/deps/spot_value-*.o
cargo rustc --manifest-path "$src/Cargo.toml" --offline --locked --release --bin spot_value --target-dir "$out" -q -- -Csave-temps
python3 "$d/compare.py" "$out"/release/deps/spot_value-*.spot_value.*-cgu.0.rcgu.o "GT\$10spot_value" 3bf4cb0 3bf4f9f
