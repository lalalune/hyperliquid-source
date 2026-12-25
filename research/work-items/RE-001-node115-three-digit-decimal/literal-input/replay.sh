set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -V
objdump --version | sed -n '1p'
readelf -wf "$n" | grep -E 'pc=0*(177b320|177bb00|177be90|17ab010|17985c0)\.\.'
for pair in '177b320 177b431' '17ab010 17ab03a' '177bb00 177bbed' '177bd2a 177bdef' '177be90 177bf6f' '177c139 177c171'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done | tee "$t/code"
imm() { local v; v=$(awk -v a="$1:" '$1==a{split($NF,v,",0x"); print v[2]}' "$t/code"); printf '%d' "0x${v:?}"; }
rustc -O --edition=2024 --crate-name decimal --crate-type rlib src/node115-three-digit-decimal/lib.rs --out-dir "$t"
rustc -O --edition=2024 "$p/check.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/test"
set -- "$(imm 177b3b6)" "$(imm 177b3db)" "$(imm 177b40b)" "$(imm 177b379)" "$(imm 177b419)" "$(imm 177b42a)" "$(imm 177bf17)" "$(( $(imm 177bee0) >> 8 ))"
echo "shifts mask errors: $*"
"$t/test" "$@"
for edit in shift missing; do
    args=("$@")
    if [[ $edit == shift ]]; then args[2]=20; else args[7]=1; fi
    if "$t/test" "${args[@]}" 2>"$t/error"; then exit 1; fi
    grep -A2 'assertion.*failed' "$t/error"
done
echo 'shift and missing-string corruptions rejected'
