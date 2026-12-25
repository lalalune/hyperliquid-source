set -euo pipefail
d=$(dirname "$0")
w=$(mktemp -d work/display.XXXXXX)
b=artifacts/node/115/hl-node
sha256sum "$b"
rustc -V
python3 -V
objdump --version | head -1
python3 -B "$d/oracle.py" > "$w/cases"
cat "$w/cases"
rustc --edition=2024 --crate-type lib --crate-name spot -O src/node115-spot-scalar-conversions/src/lib.rs -o "$w/libspot.rlib"
rustc --edition=2024 -O "$d/check.rs" --extern spot="$w/libspot.rlib" -o "$w/check"
"$w/check" < "$w/cases"
for sub in 's/tick size/tick sizes/' 's/12.25@-0/-0@12.25/'; do
    sed "$sub" "$w/cases" > "$w/bad"
    if "$w/check" < "$w/bad" > "$w/error" 2>&1; then exit 1; fi
    grep 'failed: status' "$w/error"
done
readelf -Wr "$b" | grep -E '^0+(64df6f0|64e0a78|64e80f0|64512f8) '
for range in 2d302be:2d3035a 41c9b70:41c9f5b 44dbe80:44dbeb6 1688740:1688774; do
    objdump -Mintel -dw --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b"
done
