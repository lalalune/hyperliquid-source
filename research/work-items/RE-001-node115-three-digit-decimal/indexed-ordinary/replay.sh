set -euo pipefail
p=$(dirname "$0")
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
rustc -V
objdump --version | sed -n '1p'
readelf -wf "$n" | grep -E 'pc=0*(177b6c0|177bb00|1797e20|161cf00)\.\.'
readelf -Wr "$n" | grep -E '^000000000(6404190|64df8c[08]|64e07d8|64df480|64df508) ' | tee "$t/rel"
grep -q '^0000000006404190 .* 161cf00$' "$t/rel"
for pair in '177bace 177bafa' '177bcea 177bd10' '1797e20 1797e8a' '17980af 179818e' '17981b5 179820b' '161cf00 161cf36'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$n" | sed 's/[[:blank:]]*$//'
done | tee "$t/code"
python3 - "$p" >"$t/rows" <<'PY'
import sys,struct
from pathlib import Path
source = Path(sys.argv[1], "../index-lookup/oracle.py").read_text()
source = source.replace('number = reg["rcx"]','assert reg["r8"] == 0; number = reg["rcx"]')
assert 'assert reg["r8"]' in source
exec(source)
assert 0x48618c+struct.unpack_from("<i",b,0x48618c)[0]==0x1797e41
PY
rustc -O --edition=2024 --crate-name decimal --crate-type rlib src/node115-three-digit-decimal/lib.rs --out-dir "$t"
rustc -O --edition=2024 "$p/check.rs" --extern decimal="$t/libdecimal.rlib" -o "$t/test"
cat "$t/rows"
byte() { od -An -tx1 -j "$(($1 - 0x1000))" -N1 "$n" | tr -d ' '; }
empty=$(awk '$1=="1798142:"{print $(NF-1)}' "$t/code")
even=$(awk '/^00000000064df8c0 /{print $NF}' "$t/rel")
odd=$(awk '/^00000000064df8c8 /{print $NF}' "$t/rel")
set -- "$t/rows" "$(byte 0x17980f2)" "$(byte 0x1798104)" "$(byte 0x1798109)" "$empty" "$even" "$odd"
echo "$2 $3 $4 $5 $6 $7"
"$t/test" "$@"
for i in 3 4 5; do
    args=("$@")
    args[i]=8
    if "$t/test" "${args[@]}" 2>"$t/error"; then exit 1; fi
    grep 'assertion.*failed' "$t/error"
done
