set -euo pipefail
d=$(dirname "$0")
c=src/node115-three-digit-decimal
n=artifacts/node/115/hl-node
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -V
objdump --version | head -1
readelf -wf "$n" | grep -E 'pc=0*(17985c0|2e51760)\.\.'
readelf -rW "$n" | grep -E '^00000000064(03f[c-e][08]|040[c-f][08]|0410[08]|df480|df508|df8c[08]|e24d0|e2548) ' >"$t/rel"
cat "$t/rel"
for pair in '179868b 1798739' '17988eb 179896c' '1798a1f 1798a46' '2e51760 2e5185e'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done
rustc --edition=2024 --crate-name decimal --crate-type rlib -O "$c/lib.rs" --out-dir "$t"
rustc --edition=2024 -O "$d/value.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/test"
byte() { od -An -tx1 -j "$(($1 - 0x1000))" -N1 "$n" | tr -d ' '; }
del=$(byte 0x17986f2)
limit=$(byte 0x1798708)
tab=$(byte 0x179870d)
empty=$(printf '%x' "$((0x17988f2 + $(od -An -td4 -j $((0x17988ee-0x1000)) -N4 "$n")))")
even=$(awk '/^00000000064df8c0 /{print $NF}' "$t/rel")
odd=$(awk '/^00000000064df8c8 /{print $NF}' "$t/rel")
echo "$del $limit $tab $empty $even $odd"
"$t/test" "$del" "$limit" "$tab" "$empty" "$even" "$odd"
negative() {
    if "$t/test" "$@" 2>"$t/error"; then exit 1; fi
    grep 'assertion.*failed' "$t/error"
}
negative "$del" "$limit" 08 "$empty" "$even" "$odd"
negative "$del" "$limit" "$tab" "$empty" "$odd" "$even"
echo 'tab and table swap corruptions rejected'
