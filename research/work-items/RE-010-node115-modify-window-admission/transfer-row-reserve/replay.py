"""Exchange mode four. ELF reader from transfer-spot-account."""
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


def rip(i, index=0):
    return i.address+i.size+i.operands[index].mem.disp


import struct

w = Path('work/row3919')
rel = sp.check_output(['readelf','-Wr',node], text=True).splitlines()


def binding(i, expected):
    slot = rip(i)
    entry, = [line for line in rel if line.startswith(f'{slot:016x} ')]
    assert 'R_X86_64_RELATIVE' in entry and int(entry.split()[-1],16) == expected
    print(hex(i.address),entry)


caller = decode(0x5588940)
for pc,i in caller.items():
    if 0x5588a15 <= pc < 0x5588a37:
        listing(i)
binding(caller[0x5588a28],0x447c3b0)
risk = decode(0x447c3b0)
for i in risk.values():
    listing(i)
binding(risk[0x447c421],0x3beb980)
binding(risk[0x447c453],0x421a520)
binding(risk[0x447c566],0x4524e40)
binding(risk[0x447c5bd],0x4524e40)
assert risk[0x447c46a].operands[0].imm == 0x47171f0
ro = next(l.split() for l in sp.check_output(['objdump','-h',node],text=True).splitlines()
          if ' .rodata ' in l)
size_ro, base, offset = (int(ro[i],16) for i in (2,3,5))
pool = image[offset:offset+size_ro]


def data(addr,n):
    assert base <= addr <= base+size_ro-n
    return pool[addr-base:addr-base+n]


scale, = struct.unpack('<d',data(rip(risk[0x447c489],1),8))
assert scale == 1.01
print('scale',scale.hex())
pred = decode(0x421a520)
for i in pred.values():
    listing(i)
target = b''.join(i.bytes for i in pred.values())
obj = w/'a.o'
symbol, = [s.split()[-1] for s in sp.check_output(['nm',obj],text=True).splitlines()
           if 'skips_reserve' in s]


def section_bytes(name):
    sp.run(['objcopy','-O','binary','-j',name,obj,w/'extract'],check=True)
    return (w/'extract').read_bytes()


raw = section_bytes('.text.'+symbol)
constants = section_bytes('.rodata.cst16')
print('Rust',symbol,len(raw),sha(raw),raw.hex())
assert len(raw)==len(target)==347
fields, vectors = set(), []
records = sp.check_output(['readelf','-Wr',obj],text=True).split('.rela.text.'+symbol+"'")[1].split('\n\n')[0]
for row in records.splitlines()[2:]:
    cols = row.split()
    print(row.strip())
    assert cols[2]=='R_X86_64_PC32' and cols[-2:]==['-','4']
    p, k = int(cols[0],16), int(cols[3],16)
    fields.update(range(p,p+4))
    i, = [i for i in pred.values() if i.address+i.size==0x421a520+p+4 and i.mnemonic=="pcmpeqb"]
    assert i.bytes[:4] in (bytes.fromhex("660f740d"),bytes.fromhex("660f7405")) and i.size==8
    addr = rip(i,1)
    v = constants[k:k+16]
    assert v==data(addr,16) and bytes([v[0]^1])+v[1:]!=data(addr,16)
    print('operand',p,hex(addr),v.hex())
    vectors.append(v)
diff = {j for j,(a,b) in enumerate(zip(raw,target)) if a!=b}
assert len(fields)==64 and len(vectors)==16 and diff<=fields
print('raw equal',347-len(diff),'stable equal',347-len(fields),'vector bytes',len(vectors)*16)
assert all(v[4:]==bytes(12) for v in vectors[::2])
keys = [head+tail[:4] for tail,head in zip(vectors[::2],vectors[1::2])]
assert len(set(keys))==8
lo,hi = -(1<<63),(1<<63)-1


def model(key,value,cost,held,exact=False):
    trace = 'S'
    if cost>hi:
        return 'Summary '+trace
    net = value-cost
    if net<lo:
        net=lo
        trace+='A'
    if key not in keys:
        trace+='R'
        if held>hi:
            return 'Reserve '+trace
        scaled = held*101//100 if exact else int(float(held)*scale)
        net-=min(hi,scaled)
        if net<lo:
            trace+='B'
            net=lo
    return f'{net} {max(net,0)} {trace}'


cases,expected=[],[]
changed=0
def add(key,value,cost,held,option):
    global changed
    cases.append(f'{key.hex()} {value} {cost} {held} {option}')
    args=key,value,cost,held or 0
    expected.append(model(*args))
    changed+=expected[-1]!=model(*args,exact=True)


for key in keys:
    for bit in range(160):
        neighbor=(int.from_bytes(key,'little')^(1<<bit)).to_bytes(20,'little')
        assert neighbor not in keys
        add(neighbor,200,1,100,bit)
for args in itertools.product(keys+[bytes(20),bytes([255])*20],
        [lo,-1,0,1,101,102,hi],[0,1,hi,hi+1],
        [None,0,1,99,100,101,2**53-1,2**53+1,hi*100//101,hi,hi+1,M],[0,1,255]):
    add(*args)
out = sp.check_output([w/'probe'],input='\n'.join(cases)+'\n',text=True)
assert out.splitlines()==expected and changed
print('passed',len(expected),'exact rational substitutions differ',changed,'result',sha(out.encode()))
