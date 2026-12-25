"""Static account lookup. ELF reader adapted from transfer-spot."""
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


caller = decode(0x5588940)
for a,i in caller.items():
    if 0x5588a85 <= a < 0x5588abd or 0x5588c49 <= a < 0x5588c8f:
        listing(i)
get = caller[0x5588a8c].operands[0].imm
default = rip(caller[0x5588aa2],1)
guard = rip(caller[0x5588a91],1)
assert get == 0x4716cc0 and default == rip(caller[0x5588c49],1) == 0x64fd958
assert guard == rip(caller[0x5588c5f],1) == default+80
section = next(line.split() for line in sp.check_output(['objdump','-h',node],text=True).splitlines()
               if ' .data ' in line)
base = int(section[5],16)+default-int(section[3],16)
assert image[base:base+84] == bytes(80)+bytes([3,0,0,0])
print('initial data',hex(default),image[base:base+84].hex())
rel = sp.check_output(['readelf','-Wr',node],text=True)


def relative(slot):
    line, = [line for line in rel.splitlines() if line.startswith(f'{slot:016x} ')]
    print(line.strip())
    assert 'R_X86_64_RELATIVE' in line
    return int(line.split()[-1],16)


assert relative(rip(caller[0x5588c81])) == 0x5c87d50
vtable = rip(caller[0x5588c66],1)
thunk = relative(vtable+24)
assert thunk == 0x3ced300
for i in decode(thunk).values():
    listing(i)
ctor = relative(default)
assert ctor == 0x3d25c00
lookup = decode(get)
assert lookup[0x4716d2c].operands[0].imm == 0x4717440
assert lookup[0x4716d50].operands[0].imm == 0x3ee69c0
assert relative(rip(lookup[0x4716d87])) == 0x1680cbf
for a,packet,filename,offset in [
    (get,'RE-002-node115-indexmap-key-link','linked-code.bin',1455),
    (0x4717440,'RE-002-node115-indexmap-hash-calls-link','linked-code.bin',734),
    (0x3ee69c0,'RE-002-node115-hashbrown-raw-link','linked-code.bin',2654),
    (ctor,'RE-004-node115-defaults-and-chain-next','bodies.bin',0),
]:
    code = decode(a)
    body = b''.join(i.bytes for i in code.values())
    path = Path('research/work-items')/packet/filename
    built = path.read_bytes()[offset:offset+len(body)]
    assert built == body and built != bytes([body[0]^1])+body[1:]
    print(path,offset,len(body),'raw equal',sha(built),'first bit corruption rejected')
    for i in code.values():
        listing(i)

# Synthetic buckets in native order before control base. Walk masks in
# increasing bit order and use explicit unrolled probe distances for 64 slots.
def reference(n, pos, value, token, h, ctrl, reverse, wrong=False):
    records = bytearray(n*112)
    for i in range(n):
        records[112*i+88+pos] = i
    key = bytearray(20)
    key[pos] = value
    def matches(i):
        k = records[112*i+88:112*i+108]
        return k[:16] == key[:16] and k[16:] == key[16:]
    if n < 2:
        return 0 if n and matches(0) else None
    for distance in ([0,16,32,48] if wrong else [0,16,48,32]):
        start = (h+distance)%64
        group = ctrl[start:start+16]
        mask = sum(1<<j for j,b in enumerate(group) if b == h >> 57)
        while mask:
            lane = (mask & -mask).bit_length()-1
            i = reverse[63-(start+lane)%64]
            if matches(i):
                return i
            mask &= mask-1
        if 255 in group:
            return None
    raise AssertionError


cases, expected = [], []
mutations = hits = 0
for n,pos,value,token,start,tag,depth in itertools.product(
        [0,1,3],range(20),[0,1,2,255],[7,8],[0,15,63],[0,127],range(4)):
    if n < 2 and (start or tag or depth):
        continue
    h = (tag<<57)+start
    ctrl = [255]*64
    reverse = [999]*64
    for d in [0,16,48,32][:depth]:
        for j in range(16):
            ctrl[(start+d+j)%64] = 128
    for i,lane in enumerate([1,8,15]):
        b = (start+[0,16,48,32][depth]+lane)%64
        ctrl[b] = tag
        reverse[63-b] = i
    ctrl += ctrl[:16]
    args = n,pos,value,token,h,ctrl,reverse
    found = reference(*args)
    mutations += found != reference(*args,wrong=True)
    pair = 'None'
    if found is not None and token == 7:
        hits += 1
        pair = f'Some([{1000+found}, {found}])'
    expected.append(f'{int(n>1)} {pair}')
    cases.append(' '.join(map(str,[n,pos,value,token,h,*ctrl,*reverse[::-1]])))
probe = 'work/acctspot3919/probe'
out = sp.check_output([probe],input='\n'.join(cases)+'\n',text=True)
assert out.splitlines() == expected and mutations > 0
print('cases',len(cases),'hits',hits,'linear stride changes',mutations,'output',sha(out.encode()))
bad = cases[-1].split()
bad[85:] = ['3']*64
p = sp.run([probe],input=' '.join(bad),text=True,capture_output=True)
assert p.returncode and 'index out of bounds' in p.stderr
print('invalid entry index rejected',p.returncode)
