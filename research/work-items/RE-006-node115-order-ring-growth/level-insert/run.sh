set -eu
p=$(dirname "$0")
s=src/node115-order-ring-growth
w=work/order-level-insert
mkdir -p "$w"
rustc -Vv
sha256sum "$s"/{lib.rs,prune.rs,tree.rs,flat.rs,consume.rs,Cargo.lock}
CARGO_TARGET_DIR="$w" cargo test --offline --locked --manifest-path "$s/Cargo.toml"
for n in 1 2; do
    rustc -O --edition=2024 --crate-name ring --crate-type lib --emit obj "$s/lib.rs" -o "$w/$n.o"
done
cmp "$w/1.o" "$w/2.o"
rustc --edition 2024 -O --crate-type rlib --crate-name ring "$s/lib.rs" -o "$w/libring.rlib"
rustc --edition 2024 -O "$p/check.rs" --extern ring="$w/libring.rlib" -o "$w/check"
"$w/check"
PYTHONPATH=tools python3 "$p/compare.py" "$w"
