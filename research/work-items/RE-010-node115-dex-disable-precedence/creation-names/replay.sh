#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep 'pc=000000000\(4469de0\|446ab10\|446a860\|446a8e0\|37c1a00\|43cd5b0\|2c46270\)'
readelf -WS "$b" | grep -E ' .text | .rodata '
readelf -Wr "$b" | grep -E "^0*(64e5fe8|64e7d18|64e6a68|64df9f8)"
base=d66b6f4f2f991f2936d8cc2f453f779aca472544
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
grep -m1 'no method named .check_registration_metadata' "$dir/base.log"
python3 - "$b" "$dir/cases" <<'PY'
import sys
from itertools import product
import capstone as cs

print("capstone", cs.__version__)
data = open(sys.argv[1], "rb").read()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
import struct,string
ops={}
for a,b in [(0x446a21c,0x446a251),(0x446a30b,0x446a3fc),(0x446a860,0x446a8d2),
            (0x446a8e0,0x446ab09),(0x446ab10,0x446ad57),(0x37c1a00,0x37c1b51),
            (0x43cd5b0,0x43cd640)]:
    for op in md.disasm(data[a-4096:b-4096],a):
        ops[op.address]=op
        print(f"{op.address:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}".rstrip())
    assert op.address+op.size==b
for a,slot in [(0x446a224,0x64e5fe8),(0x446a3b2,0x64e7d18),(0x446a933,0x64e6a68)]:
    assert a+6+ops[a].operands[0].mem.disp==slot
def imm(a):
    return ops[a].operands[-1].imm
assert imm(0x446aa97)==0x37c1a00 and imm(0x446a316)==0x446a860
for i in range(3):
    n=struct.unpack_from('<Q',data,0x7d35d0+8*i)[0]
    p=0x7d35e8+struct.unpack_from('<i',data,0x7d35e8+4*i)[0]
    print(i,hex(p),data[p:p+n])
print(data[0x436b93:0x436bc8])
fragments=[]
for a,op in ops.items():
    if 0x446ab10<=a<0x446ad57 and op.mnemonic=='call':
        assert imm(a)==0x43cd5b0
        lea=ops[a-18]
        start=lea.address+lea.size+lea.operands[1].mem.disp
        fragments.append(data[start:start+imm(a-11)].decode())
print(fragments)
assert len(fragments)==14
mask=2**64-1
def oracle(name,mut=0):
    length=len(name.encode()) if mut!=1 else len(name)
    if (length+ops[0x446ab10].operands[1].mem.disp)&mask < imm(0x446ab14)&mask:
        return 0
    bad=any((ord(c)+imm(0x446acd9))&0xffffffff <= imm(0x446acde)&0xffffffff for c in name)
    if mut==2 and bad: return 2
    if any((s==name if mut==3 else s in name) for s in fragments): return 1
    return imm(0x446acdc if bad else 0x446ace3)
changes=[0]*3
total=0
with open(sys.argv[2],'w') as f:
    for n in range(5):
        for letters in product(string.ascii_lowercase,repeat=n):
            name=''.join(letters)
            v=oracle(name)
            print(v,-1,name,file=f)
            total+=1
            changes[2]+=v!=oracle(name,3)
    for name,length in product(['abc','abcd','bar','foo','abx','xy','xyza','spot','hlX','Ahl','HL','hl','a','é','aéé','😀','a1','xusd','abcde','a\x00'],[0,1,49,50,51,100,101]):
        v=oracle(name)
        for i in range(3):
            changes[i]+=v!=oracle(name,i+1)
        if length>100: v=6
        elif v==imm(0x446a22a):
            add=imm(0x446a243)
            if (length+add)&mask <= imm(0x446a247)&mask: v=4
            elif name in [data[0x45a090:0x45a094].decode(),'abc','abx','bar','abcd','foo']: v=5
        print(v,length,name,file=f)
        total+=1
print('cases',total,'mutations',changes)
assert all(changes)
PY
packet=$(dirname "$0")
for build in green repeat; do
    cargo build -q --release --offline --locked --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/$build"
done
python3 "$packet/place.py" "$dir/green/release/libdex_registry.rlib" "$dir/repeat/release/libdex_registry.rlib" "$dir/body.json"
cmp "$dir/body.json" "$packet/body.json"
sha256sum "$packet/body.json"
echo 'Patched registry debug and release'
test_registry . green
cargo test -q --offline --locked --release --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
cargo build -q --offline --locked --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
rustc -O --edition 2021 "$(dirname "$0")/compare.rs" -L dependency="$dir/green/debug/deps" --extern dex_registry="$dir/green/debug/libdex_registry.rlib" -o "$dir/compare"
"$dir/compare" <"$dir/cases"
