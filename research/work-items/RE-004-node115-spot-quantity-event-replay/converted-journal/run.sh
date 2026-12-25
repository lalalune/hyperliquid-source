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
# Corrupt the first byte of the key at journal +152.
awk 'NR==1 {$5=substr($5,1,304) "ff" substr($5,307)}1' "$w/cases" > "$w/bad"
if "$w/check" < "$w/bad" > "$w/fail" 2>&1; then exit 1; fi
grep 'byte 152 differs' "$w/fail"
objdump -Mintel -dw --start-address=0x2d30465 --stop-address=0x2d305ba "$b"
