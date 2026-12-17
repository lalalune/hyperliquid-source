set -eu
d=$(dirname "$0")
out=work/re007-spot-hold
if [ $# -ge 1 ]; then out=$1; fi
rustc -V
cargo -V
python3 -V
objdump -V | head -1
sha256sum "$d/candidate/Cargo.toml" "$d/candidate/Cargo.lock" "$d/candidate/src/main.rs"
cargo rustc --manifest-path "$d/candidate/Cargo.toml" --offline --locked --release --target-dir "$out" -q -- -Csave-temps
python3 "$d/compare.py" "$out"/release/deps/spot_hold-*.spot_hold.*-cgu.0.rcgu.o spot_hold_raise 3bf4b00 3bf4c25
