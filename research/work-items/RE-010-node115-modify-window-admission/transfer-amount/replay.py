"""RE-010 static amount reduction. ELF decoding adapted from sibling transfer-legs."""
import hashlib
import itertools
import re
import subprocess as sp
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

node = Path('artifacts/node/115/hl-node')
image = node.read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(image) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-010 #3919', sha(image), cs.__version__)
print(sp.check_output(['readelf', '-v'], text=True).splitlines()[0])
frames = sp.check_output(['readelf', '-wf', node], text=True)
fde = {int(a, 16): int(b, 16) for a,b in re.findall(r'FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)', frames)}
section = next(line.split() for line in sp.check_output(['objdump','-h',node],text=True).splitlines()
               if ' .text ' in line)
size, va, _, off = (int(s,16) for s in section[2:6])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
M = 2**64-1


def decode(start):
    end = fde[start]
    assert va <= start < end <= va+size
    raw = image[start-va+off:end-va+off]
    print('FDE', hex(start), hex(end), sha(raw))
    code = {i.address:i for i in md.disasm(raw,start)}
    assert sum(i.size for i in code.values()) == len(raw)
    return code


def listing(i):
    print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())


outer = decode(0x55806e0)
code = decode(0x5588940)
assert outer[0x5580900].operands[0].imm == 0x5588940
for pc, i in outer.items():
    if 0x55808d4 <= pc <= 0x558091b:
        listing(i)
for i in code.values():
    listing(i)
assert fde[0x5588940] == 0x5588d84
rel = sp.check_output(['readelf','-Wr',node],text=True)
for pc, dest in [(0x5588a28,0x447c3b0),(0x5588c04,0x4524e40),(0x5588cb2,0x4524e40)]:
    i = code[pc]
    slot = i.address+i.size+i.operands[0].mem.disp
    line, = [x for x in rel.splitlines() if x.startswith(f'{slot:016x} ')]
    assert 'R_X86_64_RELATIVE' in line and int(line.split()[-1],16)==dest
    print(hex(pc),line)
H = 1<<63
magic = code[0x5588c15].operands[1].imm
pre, post = [code[x].operands[1].imm for x in (0x5588c11,0x5588c22)]
assert code[0x5588c1f].op_str == 'rcx' and code[0x5588c1f].mnemonic=='mul'
# floor(n * magic / 2**66) = floor(n / 25), n <= (2**64-1)>>2
den = 1 << (64+post)
assert pre==2 and 0 <= (25*magic-den)*(M>>pre) < den
print('reciprocal excess',25*magic-den,'denominator',den)
def trace(case, flip=False):
    s,d,m,c,u,b,a,r = case
    t = ''
    enabled = False
    if d:
        t += str(d)
        if d>=5:
            return t+' Err(DestinationBounds)'
        # OF on cmp 0,marker at 558899e
        enabled = bool(m & ((-m)&M) & H) == flip
        if enabled:
            if c&H:
                return t+' Err(NegativeCeiling)'
            diff = (c-u)&M
            if (c^u)&(c^diff)&H:
                t += 'O'
                diff = H-1 + int(not(diff&H))
            cap = 0 if diff&H else diff
    if s:
        t += str(s)
        if s>=5:
            return t+' Err(SourceBounds)'
        if s==2:
            return t+'T Ok(0)'
        t += 'B'
        x = b if 0<b<H else 0
    else:
        t += 'S'
        if a<r:
            t += 'U'
            x = 0
        else:
            x = (((a-r)>>pre)*magic)>>(64+post)
    if enabled and x>=cap:
        x = cap
    return f'{t} Ok({x})'

cases = list(itertools.product([0,1,2,5],[0,3,5],[0,H,H+1,M],
    [0,1,9,H-1,H,M],[0,1,10,H,H+1,M],[0,1,10,H-1,H,M],
    [0,99,100,101,1000,M],[0,1,M]))
payload = ''.join(' '.join(map(str,c))+'\n' for c in cases)
output = sp.check_output(['work/amount3919/probe'],input=payload,text=True)
actual = output.splitlines()
expected = [trace(c) for c in cases]
assert actual == expected
bad = sum(x!=trace(c,True) for x,c in zip(actual,cases))
assert bad
print('cases',len(cases),'input',sha(payload.encode()),'output',sha(output.encode()),
      'inverted jno differences',bad)
for key in ['3O1B','3SU','32T','3S','35','5','3']:
    print(next((case,x) for case,x in zip(cases,actual) if x.split()[0]==key))
