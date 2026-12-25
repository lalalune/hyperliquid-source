set -eu
p=$(dirname "$0")
s=src/node115-order-ring-growth
w=work/order-tree-remove
mkdir -p "$w"
rustc -Vv
readelf --version | head -1
sha256sum "$s"/{lib.rs,tree.rs,flat.rs,Cargo.lock}
CARGO_TARGET_DIR="$w" cargo test --locked --offline --manifest-path "$s/Cargo.toml"
for n in 1 2; do
    rustc -O --edition=2024 --crate-name ring --crate-type lib --emit obj "$s/lib.rs" -o "$w/$n.o"
done
cmp "$w/1.o" "$w/2.o"
sha256sum "$w/"*.o
PYTHONPATH=tools python3 "$p/compare.py" "$w"
