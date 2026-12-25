set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -V
objdump --version | sed -n '1p'
readelf -wf "$n" | grep -E 'pc=0*(17985c0|161c3f0|161c4c0|635de30|2e51760)\.\.'
readelf -Wr "$n" | grep -E '^000000000(64040e0|6404108|64df4a0|64df8c[08]) ' | tee "$t/rel"
for pair in '2e517fb 2e5183c' '1798710 1798739' '161c3f0 161c4ba' '161c4c0 161c5a1'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done | tee "$t/code"
field() { awk -v a="$1:" '$1==a{split($NF,v,",0x"); print v[2]}' "$t/code"; }
mask=$(field 161c505)
size=$(field 161c4ef)
test "$size" = "$(field 161c41b)"
even=$(awk '/64df8c0 /{print $NF}' "$t/rel")
odd=$(awk '/64df8c8 /{print $NF}' "$t/rel")
rustc -O --edition=2024 --crate-name decimal --crate-type rlib src/node115-three-digit-decimal/lib.rs --out-dir "$t"
rustc -O --edition=2024 "$p/check.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/test"
"$t/test" "$mask" "$size" "$even" "$odd"
for pair in "ffffffffffffffff $size" "$mask 10"; do
    set -- $pair
    if "$t/test" "$1" "$2" "$even" "$odd" 2>"$t/error"; then exit 1; fi
    grep -A2 'assertion.*failed' "$t/error"
done
echo 'mask and control size corruption rejected'
