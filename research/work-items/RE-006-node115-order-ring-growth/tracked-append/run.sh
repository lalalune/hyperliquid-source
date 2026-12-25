set -eu
p=$(dirname "$0")
s=src/node115-order-ring-growth
w=work/order-tracked-append
mkdir -p "$w"
rustc -Vv
sha256sum "$s"/*.rs "$s/Cargo.lock" tools/book_insert_ring_115.py
CARGO_TARGET_DIR="$w" cargo test --locked --offline --manifest-path "$s/Cargo.toml"
for i in 1 2; do
    mkdir -p "$w/$i"
    rustc --edition 2024 -O --crate-type rlib --crate-name ring "$s/lib.rs" -o "$w/$i/libring.rlib"
done
cmp "$w/1/libring.rlib" "$w/2/libring.rlib"
sha256sum "$w"/{1,2}/libring.rlib
rustc --edition 2024 -O "$p/check.rs" --extern ring="$w/1/libring.rlib" -o "$w/check"
PYTHONPATH=tools python3 "$p/replay.py" "$w/check"
