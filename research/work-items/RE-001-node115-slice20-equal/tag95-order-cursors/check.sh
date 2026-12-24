set -eu
p=$(dirname "$0")
s=src/node115-slice20-equal
mkdir -p work
tmp=$(mktemp -d work/order95.XXXXXX)
rustc -Vv
python3 -V
readelf --version | head -1
cat "$s/tag95_native.rs" "$p/order.rs" > "$tmp/probe.rs"
(cd "$tmp"
for pass in a b; do
  rustc --edition=2024 -O --crate-type lib --emit=obj probe.rs -o "$pass.o"
done
cmp a.o b.o
sha256sum probe.rs a.o b.o)
python3 -Bu "$p/check.py" "$tmp/a.o"
