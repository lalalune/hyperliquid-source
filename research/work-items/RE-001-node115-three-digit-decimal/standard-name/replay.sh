set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
rustc -V
python3 -V
objdump --version | sed -n '1p'
python3 "$p/trace.py" >"$t/map"
cat "$t/map"
readelf -wf "$n" | grep -E 'pc=0*(2e51860|2e54310)\.\.'
readelf -Wr "$n" | grep '^00000000064e8978 '
for pair in '2e543e6 2e543fc' '2e51860 2e51890' '2e51909 2e5190c'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done
rustc -O --edition=2024 --crate-name decimal --crate-type rlib src/node115-three-digit-decimal/lib.rs --out-dir "$t"
rustc -O --edition=2024 "$p/check.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/test"
"$t/test" "$t/map"
for edit in 's/^0 accept$/80 accept/' 's/^67 te$/67 TE/'; do
    sed "$edit" "$t/map" >"$t/bad"
    if "$t/test" "$t/bad" 2>"$t/error"; then exit 1; fi
    grep -A2 'assertion.*failed' "$t/error"
done
echo 'tag and spelling corruptions rejected'
