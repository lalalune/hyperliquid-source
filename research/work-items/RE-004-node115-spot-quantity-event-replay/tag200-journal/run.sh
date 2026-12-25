#!/bin/bash
set -euo pipefail
d=$(dirname "$0")
p=src/node115-spot-scalar-conversions
b=artifacts/node/115/hl-node
w=$(mktemp -d work/converted.XXXXXX)
sha256sum "$b"
rustc -V
python3 --version
objdump --version | head -1
python3 -B "$d/oracle.py" > "$w/cases"
sha256sum < "$w/cases"
rustc --edition=2024 --crate-type lib --crate-name spot -O "$p/src/lib.rs" -o "$w/libspot.rlib"
rustc --edition=2024 -O "$d/check.rs" --extern spot="$w/libspot.rlib" -o "$w/check"
"$w/check" < "$w/cases"
sed '1s/bypass/convert/' "$w/cases" > "$w/bad"
if "$w/check" < "$w/bad" > "$w/fail" 2>&1; then exit 1; fi
grep 'word=0' "$w/fail"
objdump -Mintel -dw --start-address=0x2d302be --stop-address=0x2d30364 "$b"
objdump -Mintel -dw --start-address=0x2d307bc --stop-address=0x2d307c9 "$b"
