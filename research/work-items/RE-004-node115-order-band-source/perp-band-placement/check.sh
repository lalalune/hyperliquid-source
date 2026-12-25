#!/bin/bash
set -euo pipefail
s=src/node115-spot-price-band
d=research/work-items/RE-004-node115-order-band-source/perp-band-placement
mkdir -p work/i3908
rustc +1.95.0 -Vv
python3 -V
for n in 1 2; do
    rustc +1.95.0 --edition 2024 --crate-name node115_spot_price_band --crate-type rlib -O "$s/lib.rs" -o work/i3908/libband.rlib
    for c in perp exempt; do
        rustc +1.95.0 --edition 2024 --crate-type lib -O --emit obj "$d/$c.rs" --extern node115_spot_price_band=work/i3908/libband.rlib -o "work/i3908/$c$n.o"
    done
done
for c in perp exempt; do cmp work/i3908/"$c"{1,2}.o; done
python3 "$d/compare.py"
rustc +1.95.0 --edition 2024 -O "$d/cases.rs" --extern node115_spot_price_band=work/i3908/libband.rlib -C link-arg=work/i3908/perp1.o -C link-arg=work/i3908/exempt1.o -o work/i3908/cases
work/i3908/cases < "$s/tests/reference-vectors.txt"
cmp work/i3908/perp-placed.bin "$d/perp-placed.bin"
