#!/bin/bash
set -euo pipefail
b=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
sha256sum "$b"
rustc -V
cargo -V
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep 'pc=000000000\(4469de0\|446b170\|2c46270\)'
readelf -WS "$b" | grep -E ' .text | .rodata '
readelf -Wr "$b" | grep -E "^0*(64e7c28|64e7c58)"
base=249842554c5cb6020661f3f783bd1fd110729f25
dir=$(mktemp -d work/lookup.XXXXXX)
git archive "$base" src/dex-registry src/node115-{date-time-display,hip3-disabled-record,hip3-disabled-state-codec} | tar xf - -C "$dir"
cp src/dex-registry/tests/integration.rs "$dir/src/dex-registry/tests/"
test_registry() {
    cargo test -q --offline --locked --manifest-path "$1/src/dex-registry/Cargo.toml" --target-dir "$dir/$2"
}
echo "RE-010 base $base with regression"
if test_registry "$dir" red >"$dir/base.log" 2>&1; then exit 1; fi
grep -m1 'unresolved import .*CreationInputs' "$dir/base.log"
python3 - "$b" "$dir/cases" <<'PY'
import sys
from itertools import product
import capstone as cs

print("capstone", cs.__version__)
data = open(sys.argv[1], "rb").read()
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops={}
for a,b in [(0x2c469f2,0x2c46a32),(0x2c46bb4,0x2c46d43),(0x4469de0,0x446a30b)]:
    for op in md.disasm(data[a-4096:b-4096],a):
        ops[op.address]=op
        print(f"{op.address:x} {op.bytes.hex()} {op.mnemonic} {op.op_str}".rstrip())
    assert op.address+op.size==b
for a,slot in [(0x2c46d22,0x64e7c28),(0x4469ef8,0x64e7c58)]:
    assert a+6+ops[a].operands[0].mem.disp==slot
def imm(a):
    assert ops[a].operands[-1].type==cs.CS_OP_IMM
    return ops[a].operands[-1].imm
assert imm(0x446a1c4)==0x3d71740
for offset,size in [(0x7d22f8,16),(0x7d22c3,30)]:
    print(hex(offset),data[offset:offset+size])
# Follow decoded branch destinations. Replace external scan and collection
# with duplicate and membership fixtures. Separate three 0xf0 reasons.
def branch(a,x,y):
    op=ops[a]
    take={'jb':x<y,'jbe':x<=y,'jae':x>=y,'je':x==y,'jne':x!=y}[op.mnemonic]
    return imm(a) if take else a+op.size
def project(n,dup,length,id,count,flag,mode,member,mut=0):
    pc=branch(0x4469e4d,n,imm(0x4469e44)+(mut==1))
    if pc==0x4469e4f: return 1
    assert pc==0x4469e90
    if branch(0x4469f0b,0xf0 if dup else 0x1a2,imm(0x4469f06))==0x4469f55: return 2
    pc=branch(0x4469f16,length,imm(0x4469f12)-(mut==2))
    if pc==0x4469f1c: return imm(0x4469f27)
    assert pc==0x4469fd1
    pc=branch(0x4469fdf,id,count+(mut==3))
    if pc==0x4469ffc: return imm(pc)
    pc=branch(0x4469fe6,flag & (255 if mut==4 else imm(0x4469fe1)),0)
    if pc==0x4469fec:
        pc=branch(0x4469ff0,mode,imm(pc))
        if pc==0x4469ff6: return imm(pc)
        pc=branch(0x446a0ba,id,imm(pc))
        if pc==0x446a0bc: return imm(pc)
    assert pc==0x446a0c5
    return 0 if member and mut!=5 else 3
changes=[0]*5
with open(sys.argv[2],'w') as f:
    for n,args in enumerate(product([0,1999,2000,2**64-1],[0,1],[0,50,100,101],
        [0,1,2,2**63,2**64-1],[0,1,2,2**64-1],[0,1,2,255],[0,3,255],[0,1]),1):
        v=project(*args)
        print(*args,v,file=f)
        for k in range(5):
            changes[k]+=v!=project(*args,mut=k+1)
assert all(changes)
print('cases',n,'mutant differences',changes)
PY
echo 'Patched registry debug and release'
test_registry . green
cargo test -q --offline --locked --release --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
cargo build -q --offline --locked --manifest-path src/dex-registry/Cargo.toml --target-dir "$dir/green"
rustc -O --edition 2021 "$(dirname "$0")/compare.rs" -L dependency="$dir/green/debug/deps" --extern dex_registry="$dir/green/debug/libdex_registry.rlib" -o "$dir/compare"
"$dir/compare" <"$dir/cases"
