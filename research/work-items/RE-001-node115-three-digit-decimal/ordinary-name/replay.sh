set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
python3 "$p/../standard-name/trace.py" >"$t/map"
head -1 "$t/map"
rustc -V
objdump --version | sed -n '1p'
readelf -wf "$n" | grep -E 'pc=0*(17985c0|2e51760|2e54310)\.\.'
readelf -Wr "$n" | grep -E '^00000000064(df8c[08]|e24d0|e2548|e8978) ' >"$t/rel"
cat "$t/rel"
for pair in '179868b 179869d' '2e51760 2e5185e' '2e54310 2e544e6'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done
table=$((0x2e51775 + $(od -An -td4 -j $((0x2e51771-4096)) -N4 "$n")))
dd if="$n" of="$t/table" bs=1 skip="$table" count=256 status=none
od -An -v -tx1 "$t/table"
short=$(od -An -tx1 -j $((0x2e54329-4096)) -N1 "$n" | tr -d ' ')
max=$(od -An -tx4 -j $((0x2e54345-4096)) -N4 "$n" | tr -d ' ')
even=$(awk '/^00000000064df8c0 /{print $NF}' "$t/rel")
odd=$(awk '/^00000000064df8c8 /{print $NF}' "$t/rel")
printf 'table=%x limits=%s,%s descriptors=%s,%s\n' "$table" "$short" "$max" "$even" "$odd"
rustc -O --edition=2024 --crate-name decimal --crate-type rlib src/node115-three-digit-decimal/lib.rs --out-dir "$t"
rustc -O --edition=2024 "$p/check.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/test"
set -- "$t/map" "$t/table" "$short" "$max" "$even" "$odd"
"$t/test" "$@" clean
for edit in quote limit; do
    if "$t/test" "$@" "$edit" 2>"$t/error"; then exit 1; fi
    grep -A2 'assertion.*failed' "$t/error"
done
echo 'quote and length corruptions rejected'
