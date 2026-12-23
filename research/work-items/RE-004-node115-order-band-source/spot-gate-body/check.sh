#!/bin/bash
set -euo pipefail
d=research/work-items/RE-004-node115-order-band-source/spot-gate-body
s=src/node115-spot-price-band
w=work/i3908
mkdir -p "$w"
rustc +1.95.0 -Vv
python3 -V
sha256sum "$s/spot_gate.rs" src/node115-u64-key-hash/lib.rs "$s/tests/reference-vectors.txt"
for i in 1 2; do
    rustc +1.95.0 -C relocation-model=pie -O --edition 2024 --crate-name spot --crate-type rlib --emit obj="$w/spot$i.o",link="$w/libspot.rlib" "$s/spot_gate.rs"
done
cmp "$w/spot1.o" "$w/spot2.o"
python3 "$d/body.py"
rustc +1.95.0 --edition 2024 -O --extern spot="$w/libspot.rlib" "$d/cases.rs" -o "$w/runspot"
"$w/runspot" <"$s/tests/reference-vectors.txt"
