#!/bin/bash
set -eu
d=$(dirname "$0")
w=work/miown
mkdir -p "$w"
sed 's/fixture(0x400/fixture(0x158/; t; s/fixture(0x158/fixture(0x400/' "$d/owner.rs" > "$w/swap.rs"
sed 's/u8::from(flag != 0)/flag/' "$d/owner.rs" > "$w/flag.rs"
rustc +1.95.0 --edition=2021 "$d/owner.rs" -o "$w/debug"
rustc +1.95.0 --edition=2021 -O "$d/owner.rs" -o "$w/release"
for m in swap flag; do
    rustc +1.95.0 --edition=2021 -O "$w/$m.rs" -o "$w/$m"
done
python3 "$d/check.py"
