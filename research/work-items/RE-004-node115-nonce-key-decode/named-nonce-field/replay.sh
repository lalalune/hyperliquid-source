#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
c=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
echo "RE-010 #3914 Linux x86-64 #115 bash $p/replay.sh"
bash "$p/../outer-array/replay.sh" >work/member-prior.log
grep -E 'target_sha256|^rustc |^Python |^GNU |^Capstone |^test result:|^guard |^mask |sequence.rs|Cargo.lock' work/member-prior.log
sha256sum src/node115-json-string-scanner/lib.rs
r=$c/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/member-probe
work/member-probe >work/member-tags
readelf -rW "$b" | grep '00000000064e08f8 .*R_X86_64_RELATIVE .*5c56b60$'
python3 - "$b" <<'PY'
import sys,capstone,struct
from collections import Counter
data=open(sys.argv[1],"rb").read()
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cs.detail=True
line=next(l for l in open('work/outer-fdes') if '1ed1180.' in l)
print(line.strip())
a,z=[int(x,16) for x in line.split("pc=")[1].split("..")]
ins={}
for i in cs.disasm(data[a-4096:z-4096],a):
    ins[i.address]=i
    if any(lo<=i.address<hi for lo,hi in [
      (0x1ed11b5,0x1ed11bf),(0x1ed1274,0x1ed136d),(0x1ed13fd,0x1ed14bd),
      (0x1ed1935,0x1ed19ff),(0x1ed24c5,0x1ed24dd),(0x1ed2568,0x1ed25ca),
      (0x1ed27bc,0x1ed2800),(0x1ed2d59,0x1ed2d80),(0x1ed3585,0x1ed3622),
      (0x1ed3859,0x1ed3880)]):
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).strip())
assert i.address+i.size==z
def imm(a,op):
    i=ins[a]
    assert i.mnemonic==op and i.operands[-1].type==capstone.CS_OP_IMM
    return i.operands[-1].imm
def rip(a):
    i=ins[a]
    m=i.operands[-1].mem
    assert m.base==capstone.x86.X86_REG_RIP
    return a+i.size+m.disp
def raw(a,n):
    x=data[a:a+n]
    print(hex(a),x.hex(),repr(x))
    return x
assert rip(0x1ed1332)==0x64e08f8
base=rip(0x1ed12ae)
table=raw(base,4*(1+imm(0x1ed135a,'cmp')))
lengths=[k-imm(0x1ed1356,'add') for k,(off,) in enumerate(struct.iter_unpack('<i',table)) if base+off==0x1ed13fd]
assert lengths==[20]
print("length dispatch",lengths)
lo,hi=[raw(rip(x),16) for x in (0x1ed142e,0x1ed143b)]
assert hi[4:]==bytes(12)
name=raw(rip(0x1ed35d2),imm(0x1ed35de,'mov'))
assert name==lo+hi[:4]
assert b'duplicate field' in raw(rip(0x1ed3606),22)
assert [ins[x].operands[0].mem.disp for x in (0x1ed12bf,0x1ed1460,0x1ed19f2,0x1ed2568)]==[0x120]*4
for a,op,dest in [(0x1ed1468,'jne',0x1ed3585),(0x1ed149d,'jae',0x1ed1935),
                  (0x1ed1939,'jne',0x1ed380c),(0x1ed1953,'call',0x1e2e860),
                  (0x1ed1975,'je',0x1ed3263),(0x1ed19fa,'jmp',0x1ed12d0),
                  (0x1ed2573,'jne',0x1ed27bc),(0x1ed2597,'mov',0),
                  (0x1ed2d59,'mov',3),(0x1ed3859,'mov',6)]:
    assert imm(a,op)==dest
rows=open('work/member-tags').read().splitlines()
assert len(rows)==22 and all(len(row)==128 for row in rows[:20])
for width in (4,3):
    bad=0
    for k,row in enumerate(rows[:20]):
        for byte,result in enumerate(row):
            key=bytearray(name)
            key[k]=byte
            tail=key[16:16+width].ljust(16,b'\0')
            bits=sum(1<<i for i in range(16) if key[i]==lo[i] and tail[i]==hi[i])
            bad+=result!=('Y' if bits==imm(0x1ed144b,'cmp') else 'N')
    print('name cases',2560,'tail width',width,'differences',bad)
    assert bad==(0 if width==4 else 20)
mask=imm(0x1ed11b5,'movabs')
colon=imm(0x1ed1935,'cmp')
for seen,row in enumerate(rows[20:]):
    expected=''.join('D' if seen else 'S' if mask>>i&1 else 'V' if i==colon else 'E' for i in range(256))
    print('seen',seen,Counter(row),'matches',row==expected)
    assert row==expected
print('ignored duplicate guard differences',sum(x!=y for x,y in zip(*rows[20:])))
assert all(x!=y for x,y in zip(*rows[20:]))
PY
