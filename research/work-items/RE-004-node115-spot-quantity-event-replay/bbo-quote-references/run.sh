set -euo pipefail
d=$(dirname "$0")
w=$(mktemp -d work/bbo.XXXXXX)
c=src/node115-spot-scalar-conversions
b=artifacts/node/115/hl-node
sha256sum "$b" "$c/src/indexed.rs"
rustc -Vv
python3 -V
python3 -c 'import elftools; print(elftools.__version__)'
objdump --version | head -1
for i in 1 2; do
    rustc --edition=2024 --crate-type lib --crate-name spot -O --emit=obj "$c/src/lib.rs" -o "$w/$i.o"
    sha256sum < "$w/$i.o"
done
cmp "$w/1.o" "$w/2.o"
python3 -B "$d/compare.py" "$w/1.o"
objdump -drw -Mintel "$w/1.o" | sed -n '/^000.*BboQuote.*>:/,/^$/p'
objdump -dw -Mintel --start-address=0x44dbe80 --stop-address=0x44dbeb6 "$b"
objdump -dw -Mintel --start-address=0x41c9e3b --stop-address=0x41c9e90 "$b"
