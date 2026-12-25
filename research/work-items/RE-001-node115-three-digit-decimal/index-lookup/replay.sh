set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -V
objdump --version | sed -n '1p'
python3 -c 'import capstone,sys;print(sys.version.split()[0],capstone.__version__)'
readelf -Wl "$n" | grep LOAD
readelf -wf "$n" | grep -E 'pc=0*(177b6c0|177bb00|177e900)\.\.'
for pair in '177b6c0 177bafa' '177bb36 177bb5e'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done
objdump -s --start-address=0x482198 --stop-address=0x482409 "$n" | sed 's/[[:blank:]]*$//'
python3 "$p/oracle.py" | tee "$t/rows"
rustc -O --edition=2024 --crate-name decimal --crate-type rlib src/node115-three-digit-decimal/lib.rs --out-dir "$t"
rustc -O --edition=2024 "$p/check.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/test"
"$t/test" "$t/rows"
for change in '19s/ 0 0 -/ 0 1 -/' '16s/65$/64/'; do
    sed "$change" "$t/rows" >"$t/bad"
    if "$t/test" "$t/bad" 2>"$t/error"; then exit 1; fi
    grep -A2 'assertion.*failed' "$t/error"
done
sed 's/wrapping_mul(72)/wrapping_mul(64)/' src/node115-three-digit-decimal/lib.rs >"$t/bad.rs"
rustc -O --edition=2024 --crate-name decimal --crate-type rlib "$t/bad.rs" --out-dir "$t"
rustc -O --edition=2024 "$p/check.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/badtest"
if "$t/badtest" "$t/rows" 2>"$t/error"; then exit 1; fi
grep -A2 'assertion.*failed' "$t/error"
