set -euo pipefail
d=$(dirname "$0")
c=src/node115-three-digit-decimal
n=artifacts/node/115/hl-node
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -V
objdump --version | head -1
readelf -wf "$n" | grep -E 'pc=0*(17985c0|2e4fe40|2e54570)\.\.'
readelf -rW "$n" | grep '00000000064e24c8 .*RELATIVE .*2e4fe40$'
for pair in '179869d 17986a6' '1798814 179884e' '2e4fe40 2e5014e' '2e54570 2e548f4'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done
objdump -s --start-address=0x618914 --stop-address=0x618934 "$n"
objdump -s --start-address=0x61a00c --stop-address=0x61a10c "$n"
dd if="$n" of="$t/table" bs=1 skip=$((0x61a00c)) count=256 status=none
rustc --edition=2024 --crate-name node115_three_digit_decimal --crate-type rlib -O "$c/lib.rs" --out-dir "$t"
rustc --edition=2024 -O "$d/transfer.rs" --extern node115_three_digit_decimal="$t/libnode115_three_digit_decimal.rlib" -o "$t/test"
"$t/test" "$t/table"
printf '\x00' | dd of="$t/table" bs=1 seek=120 conv=notrunc status=none
if "$t/test" "$t/table" 2>"$t/error"; then exit 1; fi
grep 'assertion.*failed' "$t/error"
echo 'corrupt table x rejected'
