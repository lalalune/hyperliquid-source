#!/bin/bash
set -eu
d=$(dirname "$0")
w=work/mi-shared-drop
mkdir -p "$w"
rustc +1.95.0 --edition=2021 "$d/drop.rs" -o "$w/debug"
rustc +1.95.0 --edition=2021 -O "$d/drop.rs" -o "$w/release"
sed 's/Field(0x168)/Field(0x410)/;t;s/Field(0x410)/Field(0x168)/' "$d/drop.rs" > "$w/reverse.rs"
sed 's/if remaining == 0/if remaining != 0/' "$d/drop.rs" > "$w/weak.rs"
sed '/^use std::thread::panicking;/d;s/Part::Storage if panicking()/Part::Storage if false/' "$d/drop.rs" > "$w/recovery.rs"
for m in reverse weak; do
    rustc +1.95.0 --edition=2021 -O "$w/$m.rs" -o "$w/$m"
done
rustc +1.95.0 --edition=2021 -O "$w/recovery.rs" -o "$w/recovery"
python3 "$d/check.py"
