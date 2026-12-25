set -eu
p=$(dirname "$0")
mkdir -p work
tmp=$(mktemp -d work/decision95.XXXXXX)
rustc -Vv
python3 -V
readelf --version | head -1
sha256sum src/node115-slice20-equal/tag95_native.rs "$p/../tag95-order-cursors/order.rs" "$p/../tag95-initial-cursors/check.py"
cat src/node115-slice20-equal/tag95_native.rs "$p/../tag95-order-cursors/order.rs" >"$tmp/probe.rs"
for name in a b; do
    rustc --edition=2024 --crate-type lib -O --emit=obj "$tmp/probe.rs" -o "$tmp/$name.o"
done
(cd "$tmp"; cmp a.o b.o; sha256sum probe.rs a.o b.o)
python3 -Bu "$p/decisions.py" "$tmp/a.o"
