set -eu
p=$(dirname "$0")
s=src/node115-order-ring-growth
w=work/mob-successor
mkdir -p "$w"
rustc -Vv
objcopy --version | head -1
sha256sum "$s"/{flat.rs,tree.rs,Cargo.lock} tools/book_insert_ring_115.py
CARGO_TARGET_DIR="$w" cargo test --offline --locked --manifest-path "$s/Cargo.toml"
for n in 1 2; do
    rustc --edition 2024 -O --crate-name ring --crate-type lib --emit obj="$w/$n.o",link="$w/libring$n.rlib" "$s/lib.rs"
    objdump -t "$w/$n.o" | grep ' F .*flat5after'
    objcopy -O binary -j '.text.*flat5after*' "$w/$n.o" "$w/$n.raw"
done
cmp "$w/1.raw" "$w/2.raw"
rustc --edition 2024 -O "$p/check.rs" --extern ring="$w/libring1.rlib" -o "$w/check"
PYTHONPATH=tools python3 "$p/replay.py" "$w/check" "$w/1.raw"
