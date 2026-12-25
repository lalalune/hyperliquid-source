set -eu
d=$(dirname "$0")
mkdir -p work
tmp=$(mktemp -d work/iter95.XXXXXX)
rustc -Vv
readelf --version | head -1
objcopy --version | head -1
python3 -V
s=src/node115-slice20-equal/tag95_native.rs
r=$d/../tag95-order-cursors/order.rs
sha256sum "$s" "$r"
cat "$s" "$r" > "$tmp/probe.rs"
for pass in a b; do
    rustc --edition=2024 --crate-type lib -O --emit=obj "$tmp/probe.rs" -o "$tmp/$pass.o"
done
cmp "$tmp/a.o" "$tmp/b.o"
(cd "$tmp"; sha256sum probe.rs a.o b.o)
python3 -Bu "$d/unwind.py" "$tmp/a.o"
