set -eu
ulimit -c 0
p=$(dirname "$0")
s=src/node115-order-ring-growth
w=work/cache-transition
mkdir -p "$w"
rustc -V
python3 -c 'import sys,capstone; print(sys.version.split()[0],capstone.__version__)'
sha256sum "$s"/{lib.rs,cache.rs,consume.rs,Cargo.lock}
export PYTHONPATH=tools
CARGO_TARGET_DIR="$w" cargo test --offline --locked --manifest-path "$s/Cargo.toml"
rustc --edition 2024 -O --crate-type rlib --crate-name ring "$s/lib.rs" -o "$w/libring.rlib"
rustc --edition 2024 -O "$p/check.rs" --extern ring="$w/libring.rlib" -o "$w/check"
python3 "$p/replay.py" "$w/check"
