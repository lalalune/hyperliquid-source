set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -V
objdump --version | sed -n '1p'
readelf -wf "$n" | grep -E 'pc=0*(177b440|177b570|177bb00|177be90|17985c0)\.\.'
readelf -Wr "$n" | grep '^00000000064e07d8 ' | tee "$t/rel"
for pair in '177bb00 177bbed' '177bd2a 177bdef' '177bf38 177bf6f' '177b579 177b5a0'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done | tee "$t/code"
rustc -O --edition=2024 --crate-name decimal --crate-type rlib src/node115-three-digit-decimal/lib.rs --out-dir "$t"
rustc -O --edition=2024 "$p/check.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/test"
set -- "$(awk '{print $NF}' "$t/rel")" "$(grep -c 'call .*177b440 ' "$t/code")" "$(awk '$1=="177b598:"{split($NF,v,",0x");print v[2]}' "$t/code")"
"$t/test" "$@"
for i in 1 2; do
    args=("$@")
    args[i]=1
    if "$t/test" "${args[@]}" 2>"$t/error"; then exit 1; fi
    grep -A2 'assertion.*failed' "$t/error"
done
echo 'single split and retained cursor mutations rejected'
