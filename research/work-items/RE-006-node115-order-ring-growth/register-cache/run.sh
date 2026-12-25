set -eu
p=$(dirname "$0")
s=src/node115-order-ring-growth
w=work/mob-register
mkdir -p "$w"
rustc -Vv
sha256sum "$s"/{cache.rs,flat.rs,Cargo.lock} tools/book_insert_ring_115.py
CARGO_TARGET_DIR="$w" cargo test --offline --locked --manifest-path "$s/Cargo.toml"
for n in 1 2; do
    mkdir -p "$w/$n"
    rustc --edition 2024 -O --crate-type rlib --crate-name ring "$s/lib.rs" -o "$w/$n/libring.rlib"
done
cmp "$w/1/libring.rlib" "$w/2/libring.rlib"
sha256sum "$w"/{1,2}/libring.rlib
rustc --edition 2024 -O "$p/check.rs" --extern ring="$w/1/libring.rlib" -o "$w/check"
PYTHONPATH=tools python3 "$p/replay.py" "$w/check"
