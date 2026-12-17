#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
rustc -vV
python3 -V
objdump -v|head -1
sha256sum "$p"/{remove.rs,compare.py,replay.sh}
readelf -WS "$b"|grep ' \.text '
readelf -wf "$b"|grep -E 'pc=0+(3903700|35b8800|359e880)\.'
objdump -dw -Mintel --start-address=0x39037b2 --stop-address=0x39037b7 "$b"
objdump -dw -Mintel --start-address=0x35b8800 --stop-address=0x35b8b23 "$b"
mkdir -p work
t=$(mktemp -d work/tracking.XXXXXXXX)
trap 'rm -rf "$t"' EXIT
for i in 1 2; do
    mkdir "$t/$i"
    rustc -O -Clto=thin -Csave-temps -Ccodegen-units=16 -Coverflow-checks=yes --edition 2024 "$p/remove.rs" --out-dir "$t/$i"
    python3 "$p/compare.py" "$t/$i"
done
for f in placed.hex comparison.json; do
    cmp "$t/1/$f" "$t/2/$f"
    cp "$t/1/$f" "$p/"
done
