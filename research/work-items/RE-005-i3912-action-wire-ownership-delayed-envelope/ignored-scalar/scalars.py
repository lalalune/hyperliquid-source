"""MIT. Derive ignored scalar dispatch from Linux #115 branch operands."""
import re
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import DIGEST, Image

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == DIGEST
image = Image(data)
ins = {}
for start in [0x1f5ab90, 0x1d75560]:
    end = image.fdes[start]
    print("FDE", hex(start), hex(end), sha256(image.read(start,end-start)).hexdigest())
    for i in image.insns(start,end):
        ins[i.address] = i
        if start != 0x1f5ab90 or 0x1f5af60 <= i.address < 0x1f5afdd:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def imm(a):
    return ins[a].operands[-1].imm

import contextlib
import io
import runpy
import struct

assert imm(0x1f5afca)==0x1d75560
lea=ins[0x1d7558e]
base=lea.address+lea.size+lea.operands[1].mem.disp
raw=image.read(base,4*(1+imm(0x1d75636)))
dispatch={i-imm(0x1d75633):base+d for i,(d,) in enumerate(struct.iter_unpack('<i',raw))}
print(hex(base),raw.hex(),{chr(k):hex(v) for k,v in dispatch.items() if v!=0x1d7580a})
tails={
    0x1d7568e:[0x1d756b2,0x1d756d1,0x1d756f1,0x1d75772],
    0x1d7570f:[0x1d75733,0x1d75752,0x1d75772],
    0x1d75780:[0x1d757a4,0x1d757c3,0x1d757e3],
}
words={k:bytes(map(imm,tails[v])) for k,v in dispatch.items() if v in tails}
containers={k for k,v in dispatch.items() if v==0x1d75648}
assert containers==set(b'[{') and len(words)==3
assert set(dispatch.values())==set(tails)|{0x1d75648,0x1d7580a}
assert all(imm(a)==0x1d75a88 for a in [
    0x1d756a3,0x1d756bf,0x1d756de,0x1d756fe,0x1d75724,0x1d75740,
    0x1d7575f,0x1d75795,0x1d757b1,0x1d757d0])
assert all(imm(a)==0x1d75ad7 for a in [
    0x1d756b6,0x1d756d5,0x1d756f5,0x1d75737,0x1d75756,
    0x1d7577b,0x1d757a8,0x1d757c7,0x1d757e8])
assert imm(0x1d75775)==imm(0x1d757e6)==0x1d75827
assert imm(0x1d75a70)==imm(0x1d75a88)==5
space=bytes(i for i in range(64) if imm(0x1d75595)>>i&1)
print(words,space)
# Reuse the sibling ELF projections and their fixtures. Each first checks
# its own primitive probe before the combined scalar probe is compared.
def replay(name, script):
    path=Path(__file__).resolve().parent.parent/name/script
    print(name,sha256(path.read_bytes()).hexdigest())
    out=io.StringIO()
    with contextlib.redirect_stdout(out):
        result=runpy.run_path(str(path))
    print(out.getvalue().splitlines()[-1])
    return result

scalar,number,string=sys.argv[1:]
sys.argv[1]=number
numbers=replay('ignored-number','numbers.py')
sys.argv[1]=string
strings=replay('ignored-string','strings.py')
def project(s, mismatch):
    token=s.lstrip(space)
    if not token:
        return 'E5'
    head=token[0]
    if head in containers:
        return 'other'
    if head in words:
        for index,b in enumerate(words[head],1):
            if index==len(token):
                return 'E5'
            if token[index]!=b:
                return f'E{mismatch}'
        return str(len(s)-len(token)+1+len(words[head]))
    if head==imm(0x1d75600):
        return strings['expected'](s,strings['jump'])
    n=numbers['expected'](s,numbers['pattern'])
    return n if n!='other' else 'E'+str(imm(0x1d75b10))

cases=numbers['cases']+strings['cases']
for k,tail in words.items():
    word=bytes([k])+tail
    for i in range(len(word)+1):
        for x in [b'']+[bytes([b]) for b in range(256)]:
            for end in [b'',word[i+1:]+b',']:
                cases.append(space+word[:i]+x+end)
payload=''.join(s.hex()+'\n' for s in cases)
actual=subprocess.check_output([scalar],input=payload,text=True).splitlines()
changed=0
for s,r in zip(cases,actual,strict=True):
    want=project(s,imm(0x1d75ad7))
    assert r==want,(s,r,want)
    changed+=r!=project(s,5)
assert changed
print('scalar matched',len(cases),'input',sha256(payload.encode()).hexdigest(),'mismatch as EOF differences',changed)
