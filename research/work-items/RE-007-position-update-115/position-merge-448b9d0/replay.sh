#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
s=src/node115-position-transition
echo "RE-007 #115 Linux x86-64 position merge"
rustc -V; cargo -V; objdump -v | head -1; python3 -V
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$s"/{Cargo.lock,src/merge.rs,tests/merge.rs}
readelf -WS "$b" | grep -E ' (\.text|\.data.rel.ro|\.rodata) '
readelf -wf "$b" | grep -E 'pc=0+(4205f50|448b9d0)\.'
readelf -Wr "$b" | grep -E '^0+(64e4ea8|648ba68|648bb70|648b9d8|648b9c0) '
python3 - <<'PY'
import hashlib,struct
b=open('artifacts/node/115/hl-node','rb').read()
body=b[0x448a9d0:0x448ac2c]
def verified(data):
    return hashlib.sha256(data).hexdigest()=='4d2f9d53c6d8a94454d1259426d8dd68b5c00b9ce7c4e01971229677dfd6a090'
assert verified(body) and len(body)==604
assert not verified(body.replace(bytes.fromhex('feffffffffffff7f'),bytes.fromhex('ffffffffffffff7f')))
print('604 bytes verified, changed limit rejected')
for a,p in [(0x648b9c0,0x435910),(0x648b9d8,0x435910),(0x648ba68,0x43df4b),(0x648bb70,0x446e52)]:
    n,l,c=struct.unpack_from('<QII',b,a-8192+8)
    print(hex(a),b[p:p+n],l,c)
i=0x1418300-1
calls=[]
while (i:=b.find(b'\xe8',i+1,0x1418300+0x4fd7700))>=0:
    if i+4101+struct.unpack_from('<i',b,i+1)[0]==0x448b9d0:
        calls.append(hex(i+4096))
print('E8 candidates',calls)
assert calls==['0x4206208']
PY
objdump -dw -Mintel --start-address=0x4205f50 --stop-address=0x4206228 "$b" | grep -E '^ 420(6020|61[d-f]|62)'
objdump -dw -Mintel --start-address=0x448b9d0 --stop-address=0x448bc2c "$b"
mkdir -p work
tmp=$(mktemp -d work/merge.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
export CARGO_TARGET_DIR=$PWD/work/risk-merge
for profile in debug release; do
    flags=()
    if [[ $profile = release ]]; then flags+=(--release); fi
    echo "$profile"
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" "${flags[@]}" --quiet -- --test-threads=1
done
sed 's/v < i64::MAX/v <= i64::MAX/' "$s/src/merge.rs" > "$tmp/merge.rs"
echo 'pub mod merge;' > "$tmp/lib.rs"
rustc --edition 2024 --crate-name node115_position_transition --crate-type lib "$tmp/lib.rs" -o "$tmp/libmut.rlib"
rustc --edition 2024 --test "$s/tests/merge.rs" --extern node115_position_transition="$tmp/libmut.rlib" -o "$tmp/check"
echo "Expected negative control: permit i64::MAX product"
if "$tmp/check" wide_integer_boundary_grid > "$tmp/result"; then exit 1; fi
grep -E 'FAILED|assertion|left:|right:' "$tmp/result"
