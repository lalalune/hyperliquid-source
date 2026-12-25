set -eu
p=$(dirname "$0")
tmp=$(mktemp -d work/thin95.XXXXXX)
rustc -Vv
python3 -V
readelf --version | head -1
sha256sum src/node115-slice20-equal/tag95_native.rs "$p/../tag95-order-cursors/order.rs"
cat src/node115-slice20-equal/tag95_native.rs "$p/../tag95-order-cursors/order.rs" | sed '/^pub fn/i #[unsafe(no_mangle)]' > "$tmp/link.rs"
(
cd "$tmp"
sha256sum link.rs
for d in a b; do
    mkdir "$d"
    rustc -Csave-temps --edition=2024 -O --crate-type cdylib -Ccodegen-units=5 -Clto=thin -Coverflow-checks=yes link.rs -o "$d/cg.so"
done
for f in a/cg.link*.rcgu.o; do cmp "$f" "b/${f#a/}"; done
cmp a/cg.so b/cg.so
sha256sum a/cg.link*.rcgu.o a/cg.so
)
python3 -B "$p/match.py" "$tmp/a" order
