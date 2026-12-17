#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
c=src/node115-nonce-key-decode
b=artifacts/node/115/hl-node
mkdir -p work
echo "RE-010 #3914 Linux x86-64 #115 bash $p/replay.sh"
bash "$p/../named-nonce-field/replay.sh" >work/positional-prior
head -12 work/positional-prior
r=$c/target/release
rustc +1.95.0 --edition 2021 "$p/probe.rs" -L dependency="$r/deps" --extern node115_nonce_key_decode="$r/libnode115_nonce_key_decode.rlib" -o work/positional-probe
work/positional-probe >work/positional-tags
python3 - "$b" <<'PY'
import sys,capstone,json
from collections import Counter
data=open(sys.argv[1],'rb').read()
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
cs.detail=True
ins={}
for file,entry in [('sequence',0x1dbe700),('outer',0x1ed1180),('outer',0x1e2e860)]:
    line=next(l for l in open('work/'+file+'-fdes') if f'{entry:x}.' in l)
    print(line.strip())
    a,z=[int(x,16) for x in line.split('pc=')[1].split('..')]
    assert a==entry
    for i in cs.disasm(data[a-4096:z-4096],a):
        ins[i.address]=i
        if a==0x1dbe700 or any(lo<=i.address<hi for lo,hi in [
            (0x1ed121e,0x1ed1227),(0x1ed19ff,0x1ed1a66),(0x1ed1ae7,0x1ed1b2d),
            (0x1ed1c38,0x1ed1c5b),(0x1ed219f,0x1ed21e5),(0x1ed2239,0x1ed223e),
            (0x1ed2320,0x1ed2392),(0x1ed23ea,0x1ed2415),(0x1ed2a3d,0x1ed2ad7),
            (0x1ed2d80,0x1ed2e04),(0x1ed2e69,0x1ed2e8c),(0x1ed309a,0x1ed30fd)]):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).strip())
    assert i.address+i.size==z
def imm(a,op):
    i=ins[a]
    assert i.mnemonic==op and i.operands[-1].type==capstone.CS_OP_IMM
    return i.operands[-1].imm
calls=[a for a,i in sorted(ins.items()) if a>=0x1ed1180 and i.mnemonic=='call'
       and i.operands[0].type==capstone.CS_OP_IMM and imm(a,'call')==0x1dbe700]
assert calls==[0x1ed1a53,0x1ed1c48,0x1ed2330,0x1ed23fa,0x1ed2df1]
for a in calls:
    assert ins[a-8].operands[1].mem.disp==0x1d0
assert imm(0x1ed1a3b,'mov')==1 and imm(0x1dbe78f,'mov')==0
assert imm(0x1ed2407,'jne')==0x1ed2a3d and imm(0x1ed2a45,'jne')==0x1ed2d80
assert imm(0x1ed2d9e,'mov')==0 and imm(0x1ed2ad2,'jmp')==0x1ed2de1
assert imm(0x1ed2a5b,'call')==imm(0x1ed1953,'call')==0x1e2e860
assert imm(0x1ed2a7d,'je')==0x1ed2415
mask=imm(0x1dbe725,'movabs')
end=imm(0x1dbe77d,'cmp')
comma=imm(0x1dbe799,'cmp')
opener=next(imm(a,'cmp') for a,i in ins.items() if 0x1e2e860<=a<0x1e2e940 and i.mnemonic=='cmp' and i.op_str.endswith('0x5b'))
def predict(a,b,mut):
    x=[a,b,opener,end,end]
    k=0
    while mask>>x[k]&1: k+=1
    if x[k]==end and mut!='required': return str(k)
    if x[k]!=comma: return 'C'
    k+=1
    while mask>>x[k]&1: k+=1
    if x[k]==end: return str(k) if mut=='accept_trailing' else 'T'
    if x[k]!=opener: return 'O'
    return str(k+2) if x[k+1]==end else 'B'
tags=open('work/positional-tags').read().strip()
assert len(tags)==65536
for m in ('original','required','accept_trailing'):
    bad=sum(t!=predict(k>>8,k&255,m) for k,t in enumerate(tags))
    print(json.dumps(dict(variant=m,cases=len(tags),differences=bad,counts=Counter(tags))))
    assert (bad==0)==(m=='original')
PY
