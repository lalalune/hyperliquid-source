set -eu
p=$(dirname "$0")
mkdir -p work
tmp=$(mktemp -d work/reject3910.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
rustc -Vv
readelf --version | head -1
sha256sum "$p/formatter.rs" src/node115-base/src/limited_display.rs
for build in 1 2; do
    rustc --edition 2024 -C opt-level=3 -C lto=thin -C codegen-units=16 -C link-arg=-Wl,--emit-relocs "$p/formatter.rs" -o "$tmp/formatter"
    python3 -B "$p/compare.py" "$tmp/formatter" >"$tmp/$build"
done
diff "$tmp/1" "$tmp/2"
cat "$tmp/1"
objdump -d -Mintel --start-address=0x1502aeb --stop-address=0x1502b5a artifacts/node/115/hl-node | sed -E 's/ <[^>]*>//g;s/[[:space:]]+$//'
objdump -s --start-address=0x438840 --stop-address=0x438859 artifacts/node/115/hl-node | sed -E 's/[[:space:]]+$//'
