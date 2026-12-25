set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -V
objdump --version | sed -n '1p'
readelf -wf "$n" | grep -E 'pc=0*(177bb00|1797e20|161cf00)\.\.'
readelf -Wr "$n" | grep -E '^000000000(6404190|64e07d8) '
for pair in '177bcea 177bd10' '1797e20 1797e41' '1798020 179806d' '1798190 17981b5' '17981e7 179820b' '161cf00 161cf36'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done
objdump -s --start-address=0x48618c --stop-address=0x4861a8 "$n" | sed 's/[[:blank:]]*$//'
test $((0x48618c + $(od -An -td4 -j $((0x48618c+6*4)) -N4 "$n"))) = $((0x1798020))
rustc -O --edition=2024 --crate-name decimal --crate-type rlib src/node115-three-digit-decimal/lib.rs --out-dir "$t"
rustc -O --edition=2024 "$p/check.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/test"
args=()
for a in 1798024 179803e 1798042 1798033 1798048 179803b 1798050 1798063 1798067 1798196 179819c 17981b2; do
    args+=("$(od -An -tx1 -j $((0x$a-4096)) -N1 "$n" | tr -d ' ')")
done
echo "${args[@]}"
"$t/test" "${args[@]}"
for pair in '2 f6' '7 07' '10 63'; do
    set -- $pair
    bad=("${args[@]}")
    bad[$1]=$2
    if "$t/test" "${bad[@]}" 2>"$t/error"; then exit 1; fi
    grep -A2 'assertion.*failed' "$t/error"
done
