#!/bin/bash
set -eu
d=$(dirname "$0")
w=work/role-erase
mkdir -p "$w"
rustc +1.95.0 --edition=2021 "$d/erase.rs" -o "$w/debug"
rustc +1.95.0 --edition=2021 -O "$d/erase.rs" -o "$w/release"
sed 's/self.first == key || self.second == key/self.first == key/' "$d/erase.rs" > "$w/one.rs"
sed 's/left + right >= 16/left + right > 16/' "$d/erase.rs" > "$w/threshold.rs"
for mutation in one threshold; do
    rustc +1.95.0 --edition=2021 -O "$w/$mutation.rs" -o "$w/$mutation"
done
python3 "$d/check.py"
