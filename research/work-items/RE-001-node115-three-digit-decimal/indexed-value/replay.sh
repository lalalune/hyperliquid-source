set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -V
objdump --version | sed -n '1p'
readelf -wf "$n" | grep -E 'pc=0*(177b440|177b570|177bb00|177be90|177b6c0|1797e20|177dd80)\.\.'
readelf -Wr "$n" | grep '^00000000064e07d8 ' | tee "$t/rel"
for pair in '177bb00 177bb73' '177bbed 177bd2a' '177be90 177bf6f' '1797e20 1797e41'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done | tee "$t/code"
test "$(grep -c 'call .*177b440 ' "$t/code")" = 1
objdump -s --start-address=0x48618c --stop-address=0x4861a8 "$n" | sed 's/[[:blank:]]*$//'
python3 "$p/../index-lookup/oracle.py" >"$t/rows"
rustc -O --edition=2024 --crate-name decimal --crate-type rlib src/node115-three-digit-decimal/lib.rs --out-dir "$t"
rustc -O --edition=2024 "$p/check.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/test"
set -- "$t/rows" "$(awk '{print $NF}' "$t/rel")" "$(awk '$1=="177bcf0:"{split($NF,v,",0x");print v[2]}' "$t/code")" "$(awk '$1=="177bcea:"{split($NF,v,"-0x");print substr(v[2],1,1)}' "$t/code")"
"$t/test" "$@"
for i in 1 2 3; do
    args=("$@")
    args[i]=3
    if [[ $i == 3 ]]; then args[i]=0; fi
    if "$t/test" "${args[@]}" 2>"$t/error"; then exit 1; fi
    grep -A2 'assertion.*failed' "$t/error"
done
