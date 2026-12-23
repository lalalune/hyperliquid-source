set -eu
p=$(dirname "$0")
s=src/node115-order-ring-growth
w=work/order-flat-drain
mkdir -p "$w"
rustc -V
objdump --version | head -1
sha256sum "$s"/{lib.rs,flat.rs,prune.rs,consume.rs,Cargo.lock}
CARGO_TARGET_DIR="$w" cargo test --offline --locked --manifest-path "$s/Cargo.toml"
for n in 1 2; do
    rustc -O --edition=2024 --crate-name ring --crate-type lib --emit obj "$s/lib.rs" -o "$w/$n.o"
    objdump -t "$w/$n.o" | grep ' F .*wrap_copy'
    objcopy -O binary -j '.text.*wrap_copy*' "$w/$n.o" "$w/$n.raw"
done
cmp "$w/1.raw" "$w/2.raw"
rustc --edition 2024 -O --crate-type rlib --crate-name ring "$s/lib.rs" -o "$w/libring.rlib"
rustc --edition 2024 -O "$p/check.rs" --extern ring="$w/libring.rlib" -o "$w/check"
"$w/check"
PYTHONPATH=tools python3 "$p/compare.py" "$w"
