set -eu
d=$(dirname "$0")
s=src/node115-slice20-equal
b=artifacts/node/115/hl-node
tmp=$(mktemp -d work/drain.XXXXXX)
trap 'rm -f "$tmp"/{liba.rlib,a.o,b.o,body,fixtures}; rmdir "$tmp"' EXIT
rustc -Vv
python3 -c 'import sys,capstone; print(sys.version,capstone.__version__)'
readelf --version | head -1
sha256sum "$s"/*.rs "$s"/Cargo.*
readelf -wf "$b" | grep 'pc=00000000051dcbd0..00000000051dcf7a'
readelf -Wr "$b" | grep -E '^00000000064df(4a0|830) '
for i in a b; do
    rustc --edition=2024 --crate-name node115_slice20_equal --crate-type lib -O --emit=obj="$tmp/$i.o",link="$tmp/liba.rlib" "$s/lib.rs"
done
cmp "$tmp/a.o" "$tmp/b.o"
(cd "$tmp"; sha256sum a.o b.o)
sec=$(objdump -t "$tmp/a.o" | awk '/ F .*tag95_drain4step/{print $4}')
objdump -t "$tmp/a.o" | grep " F .*tag95_drain4step"
objdump -r -j "$sec" "$tmp/a.o" | tail -n+4 | sed 's/ *$//'
objcopy -O binary -j "$sec" "$tmp/a.o" "$tmp/body"
rustc --edition=2024 -O "$d/fixtures.rs" --extern node115_slice20_equal="$tmp/liba.rlib" -o "$tmp/fixtures"
python3 -B "$d/replay.py" "$tmp"
(cd "$s"; cargo test --offline --locked -q; cargo test --offline --locked --release -q
cargo clippy --offline --locked --all-targets -q -- -D warnings; cargo fmt --check)
echo 'Clippy and fmt PASS'
