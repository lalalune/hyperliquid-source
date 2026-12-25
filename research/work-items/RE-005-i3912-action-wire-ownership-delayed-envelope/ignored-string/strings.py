"""MIT. Derive ignored string grammar from Linux #115 branch operands."""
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
for start in [0x1f5ab90, 0x1d75560, 0x5c56dd0, 0x5c567c0, 0x5c571d0]:
    end = image.fdes[start]
    print("FDE", hex(start), hex(end), sha256(image.read(start,end-start)).hexdigest())
    for i in image.insns(start,end):
        ins[i.address] = i
        if start != 0x1f5ab90 or 0x1f5af60 <= i.address < 0x1f5afdd:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def imm(a):
    return ins[a].operands[-1].imm

import struct

def rip(a):
    i = ins[a]
    return a + i.size + i.operands[-1].mem.disp

assert imm(0x1f5afca) == 0x1d75560
assert rip(0x1d75802) == rip(0x1d759f7) == 0x64e1328
assert image.reloc[0x64e1328] == (8, 0x5c56dd0)
assert imm(0x5c56dde) == imm(0x5c56e13) == 0x5c567c0
assert imm(0x5c56e72) == 0x5c571d0 and imm(0x5c56e7c) == 0x5c56e10
quote = imm(0x1d75600)
slash = imm(0x5c56e39)
assert quote == imm(0x5c567e9) == imm(0x5c56eb7)
assert slash == imm(0x5c567f2)
space = bytes(i for i in range(64) if imm(0x1d75595)>>i&1)
base = rip(0x5c56df4)
offset = -imm(0x5c56e5b)&255
entries = imm(0x5c56e5e)+1
table = image.read(base, entries*4)
print(hex(base), table.hex())
jump = {offset+i:base+d for i,(d,) in enumerate(struct.iter_unpack('<i',table))}
assert set(jump.values()) == {0x5c56e10,0x5c56ead,0x5c56e6c}
print({hex(a):bytes(k for k,v in jump.items() if v==a) for a in set(jump.values())})

def words(a):
    kind, addr = image.reloc[rip(a)]
    assert kind == 8
    raw = image.read(addr,512)
    print(hex(rip(a)),hex(addr),raw.hex())
    return struct.unpack('<256h',raw)

hi,lo = words(0x5c57219),words(0x5c57220)
assert imm(0x5c5725b)==imm(0x5c56ed1)==imm(0x5c56e80)==4
assert imm(0x5c57270)==imm(0x5c56ead)==12

def expected(s, dispatch):
    i = len(s)-len(s.lstrip(space))
    if i==len(s) or s[i]!=quote:
        return 'other'
    i+=1
    while i<len(s):
        x=s[i]
        i+=1
        if x==quote:
            return str(i)
        if x<imm(0x5c567fb):
            return 'E'+str(imm(0x5c56ee2))
        if x!=slash:
            continue
        if i==len(s):
            return 'E4'
        dest=dispatch.get(s[i],0x5c56ead)
        i+=1
        if dest==0x5c56ead:
            return 'E12'
        if dest==0x5c56e6c:
            if len(s)-i<=imm(0x5c571e8):
                return 'E4'
            a,b,c,d=s[i:i+4]
            if (((hi[a]|lo[b])<<8)|hi[c]|lo[d])<0:
                return 'E12'
            i+=4
    return 'E4'

cases=[b' "\\u%04x",' % n for n in range(65536)]
for prefix in [b'',b'"',b'"12345678901234567',b'"\\',b'"\\u',b'"\\u1',b'"\\u12',b'"\\u123',b'"\\ud800\\']:
    for x in [b'']+[bytes([i]) for i in range(256)]:
        for tail in [b'', b'000"', b'"!', b'\\uDC00"']:
            cases.append(b'\r\t'+prefix+x+tail)
actual=subprocess.check_output([sys.argv[1]],input=''.join(s.hex()+'\n' for s in cases),text=True).splitlines()
assert len(actual)==len(cases)
for s,r in zip(cases,actual):
    assert r==expected(s,jump),(s,r,expected(s,jump))
bad=dict(jump)
bad[117]=0x5c56e10
changed=sum(r!=expected(s,bad) for s,r in zip(cases,actual))
assert changed
print('matched',len(cases),'mutant disagreements',changed)
