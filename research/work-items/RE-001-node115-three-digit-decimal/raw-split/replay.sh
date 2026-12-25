set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -V
objdump --version | sed -n '1p'
readelf -wf "$n" | grep -E 'pc=0*(161d5f0|161d6b0|177b440|177b570|177e700|177bb00)\.\.'
readelf -Wr "$n" | grep -E '^00000000064e0(8e8|7d8) ' | tee "$t/rel"
grep -q '64e08e8 .*RELATIVE .*161d6b0$' "$t/rel"
for pair in '161d5f0 161d6ac' '161d6b0 161d81d' '177b440 177b563' '177b570 177b6be' '177e700 177e732' '177bd51 177bdea'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done | tee "$t/code"
rustc -O --edition=2024 --crate-name decimal --crate-type rlib src/node115-three-digit-decimal/lib.rs --out-dir "$t"
rustc -O --edition=2024 "$p/check.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/test"
imm() { awk -v a="$1:" '$1==a{split($NF,v,",0x");print v[2]}' "$t/code"; }
set -- "$(awk '/64e07d8/{print $NF}' "$t/rel")" "$(imm 161d602)" "$(imm 161d634)" "$(imm 161d638)" "$(imm 161d6e9)" "$(imm 177b598)"
"$t/test" "$@"
for i in 0 1 5; do
    args=("$@")
    args[i]=1
    if "$t/test" "${args[@]}" 2>"$t/error"; then exit 1; fi
    grep -A2 'assertion.*failed' "$t/error"
done
echo 'table, offset shift and reset mutations rejected'
