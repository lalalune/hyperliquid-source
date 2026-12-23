set -eu
p=$(dirname "$0")
s=src/node115-restart-threshold
t=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $t" | sha256sum -c -
rustc -V
uname -sm
objdump --version | head -1
readelf -wF "$t" | grep -E 'FDE.*pc=0*(162a290|2aeaef0|1629690)'
readelf -Wr "$t" | grep -E '064df848 |064e0(fc0|990) '
for pair in '162a290 162a42b' '2aeff29 2aeffe8' '2aefea7 2aefeb4'; do
    set -- $pair
    objdump -Mintel -d --start-address=0x"$1" --stop-address=0x"$2" "$t"
done
python3 - <<'PY'
from struct import unpack_from
data=open('artifacts/node/115/hl-node','rb').read()
for a,v in [(0x458d50,1e9),(0x459010,float('inf')),(0x459568,600.)]:
    assert unpack_from('<d',data,a)[0]==v
    print(hex(a),data[a:a+8].hex(),v)
table=data[0x46bcaa:0x46bcaa+400]
print(hex(0x46bcaa),table.hex())
def valid(t):
    return all(t[y]==(y+3)//4-(y+99)//100+(y+399)//400 for y in range(400))
assert valid(table)
for i in range(400):
    bad=bytearray(table)
    bad[i]^=1
    assert not valid(bad)
print('400/400 table bit flips detected')
PY
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
for opt in 0 3; do
    rustc --edition=2024 -Copt-level=$opt --crate-name node115_restart_threshold --crate-type rlib "$s/src/lib.rs" -o "$d/librestart.rlib"
    rustc --edition=2024 -Copt-level=$opt "$p/oracle.rs" --extern node115_restart_threshold="$d/librestart.rlib" -o "$d/oracle"
    "$d/oracle"
done
cargo test --offline --locked --manifest-path "$s/Cargo.toml" --quiet
