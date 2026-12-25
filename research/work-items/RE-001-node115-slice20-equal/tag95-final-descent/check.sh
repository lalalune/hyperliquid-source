set -eu
d=$(dirname "$0")
t=$(mktemp -d work/descent.XXXXXX)
rustc -Vv
python3 -V
objdump --version | head -1
cat src/node115-slice20-equal/tag95_native.rs "$d/../tag95-order-cursors/order.rs" > "$t/probe.rs"
for x in a b; do
  rustc --edition=2024 --crate-type lib -O --emit=obj "$t/probe.rs" -o "$t/$x.o"
done
(cd "$t"; cmp a.o b.o; sha256sum probe.rs a.o b.o)
python3 -Bu "$d/check.py" "$t/a.o"
