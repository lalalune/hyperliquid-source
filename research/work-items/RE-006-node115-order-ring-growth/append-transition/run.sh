set -eu
p=$(dirname "$0")
s=src/node115-order-ring-growth
w=work/book
mkdir -p "$w"
rustc -V
sha256sum "$s"/{append,lib}.rs tools/book_insert_ring_115.py
CARGO_TARGET_DIR="$w" cargo test --locked --offline --manifest-path "$s/Cargo.toml"
PYTHONPATH=tools python3 "$p/../verify.py"
rustc --edition 2024 -O --crate-type rlib --crate-name ring "$s/lib.rs" -o "$w/libring.rlib"
rustc --edition 2024 -O "$p/check.rs" --extern ring="$w/libring.rlib" -o "$w/check"
PYTHONPATH=tools python3 "$p/replay.py" "$w/check"
