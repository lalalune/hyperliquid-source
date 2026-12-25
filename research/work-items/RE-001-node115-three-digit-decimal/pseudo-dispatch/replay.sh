set -euo pipefail
d=$(dirname "$0")
c=src/node115-three-digit-decimal
n=artifacts/node/115/hl-node
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -V
objdump --version | head -1
readelf -wf "$n" | grep -E 'pc=0*(17985c0|1798c00|17a0950)\.\.'
readelf -rW "$n" | grep -E '00000000064(dfca8|e24c8) '
objdump -s --start-address=0x486238 --stop-address=0x486250 "$n" | sed 's/[[:blank:]]*$//'
for pair in '17985c0 1798ad5' '1798c00 1798c97' '17a0950 17a0a0d'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done
rustc --edition=2024 --crate-name decimal --crate-type rlib -O "$c/lib.rs" --out-dir "$t"
rustc --edition=2024 -O "$d/check.rs" --extern node115_three_digit_decimal="$t/libdecimal.rlib" -o "$t/test"
python3 "$d/names.py" "$t/names"
"$t/test" "$t/names"
python3 "$d/names.py" "$t/names" corrupt
if "$t/test" "$t/names" 2>"$t/error"; then exit 1; fi
grep 'assertion.*failed' "$t/error"
echo 'path compare corruption detected'
