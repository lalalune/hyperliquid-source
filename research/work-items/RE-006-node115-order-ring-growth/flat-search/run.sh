set -eu
p=$(dirname "$0")
s=src/node115-order-ring-growth
w=work/order-flat-search
mkdir -p "$w"
rustc -Vv
objcopy --version | head -1
sha256sum "$s"/{flat.rs,lib.rs,Cargo.lock}
CARGO_TARGET_DIR="$w" cargo test --locked --offline --manifest-path "$s/Cargo.toml"
for n in 1 2; do
    rustc -O --edition=2024 --crate-name ring --crate-type lib --emit obj "$s/lib.rs" -o "$w/$n.o"
    objdump -t "$w/$n.o" | grep ' F .*flat6locate'
    objcopy -O binary -j '.text.*flat6locate*' "$w/$n.o" "$w/$n.raw"
done
cmp "$w/1.raw" "$w/2.raw"
PYTHONPATH=tools python3 "$p/check.py" "$w"
