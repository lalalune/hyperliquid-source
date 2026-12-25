"""Static Exchange spot lookup. ELF reader adapted from sibling transfer-amount."""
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


import json
code = decode(0x5588940)
pc = 0x5588b3f
call = code[pc]
assert call.mnemonic=='call' and call.bytes[0]==0xe8
def resolve(data):
    return pc+5+int.from_bytes(data[1:], 'little',signed=True)
addr = resolve(call.bytes)
assert addr==0x45584b0
bad = bytearray(call.bytes)
bad[1] ^= 1
assert resolve(bad)!=addr
print('redirected',hex(resolve(bad)))
for a,i in code.items():
    if 0x5588a85<=a<0x5588b87 or 0x5588be2<=a<0x5588c26:
        listing(i)
body = decode(addr)
for i in body.values():
    listing(i)
target = b''.join(i.bytes for i in body.values())
f = Path('research/work-items/RE-001-node115-foundation-map-search')
record, = [x for x in json.loads((f/'records.json').read_text())['records'] if x['start']==addr]
assert record['end']==fde[addr] and len(target)==289
offset = record['source_offset']
built = bytes.fromhex((f/'rebuilt.hex').read_text())[offset:offset+len(target)]
assert built==target and sha(built)==record['source_body_sha256']
print('foundation', offset, len(target), sha(built), 'raw identical')
w=Path('work/spot3919')
symbol, = [x.split() for x in sp.check_output(['nm','-S',w/'a.o'],text=True).splitlines()
           if '6search' in x and ' T ' in x]
print('standalone',symbol)
sp.run(['objcopy','-O','binary','-j','.text.'+symbol[-1],w/'a.o',w/'search.bin'],check=True)
raw=(w/'search.bin').read_bytes()
assert len(raw)==int(symbol[1],16)>0
print('standalone length',len(raw),sha(raw),raw.hex())
print('target length',len(target),'equal',raw==target)

def binary(keys,k):
    # cmp/cmova retains lower base when candidate exceeds the key.
    n=len(keys)
    if not n:
        return False,0
    base=0
    while n>1:
        half=n>>1
        if keys[base+half]<=k:
            base+=half
        n-=half
    return keys[base]==k,base+int(keys[base]<k)

def search(a,b,k):
    if b and b[0]<=k:
        if b[0]==k:
            return True,len(a)
        hit,i=binary(b,k)
        return hit,i+len(a)
    return binary(a,k)

def pair(k):
    return (k*137&M,k+13&M)
def emit(p):
    a,b=p or (0,0)
    return f'{a} {b} {max(0,a-b)//100}'

def deque(flip=False):
    for n,head,k in itertools.product(range(17),range(16),[*range(34),M]):
        slots=[None]*16
        for i in range(n):
            slots[(head+i)%16]=2*i+1
        hit,i=search(slots[head:head+n],slots[:max(0,head+n-16)],k)
        pos=i+head
        if pos>=16:
            pos-=16
        if flip:
            pos=i
        value=pair(slots[pos]) if hit and i<n and slots[pos]!=None else None
        yield ('H' if hit else 'M')+str(i)+' '+emit(value)

# Native parallel arrays. Keys begin at +8, values at +0x48.
def node(keys,children=()):
    mem={0x16a:len(keys)}
    for i,k in enumerate(keys):
        mem[8+8*i]=k
        mem[0x48+24*i],mem[0x50+24*i]=pair(k)
    for i,c in enumerate(children):
        mem[0x170+8*i]=c
    return mem

root=node([7,13],[node([1,3]),node([9,11]),node([1<<63,M])])
def tree(t,h,k,stride=24):
    while t:
        for i in range(t[0x16a]):
            v=t[8+i*8]
            if k==v:
                return t.get(0x48+i*stride,0),t.get(0x50+i*stride,0)
            if k<v:
                break
        else:
            i=t[0x16a]
        if not h:
            return None
        t=t[0x170+i*8]
        h-=1

def trees(stride):
    return [emit(tree(t,1,k,stride)) for k in [*range(16),(1<<63)-1,1<<63,(1<<63)+1,M]
            for t in [root,None]]
out=sp.check_output([w/'probe'],text=True)
expected=list(deque())+trees(24)
assert out.splitlines()==expected
for name,bad in [('ignore head',list(deque(True))+trees(24)),('tree stride 32',list(deque())+trees(32))]:
    count=sum(x!=y for x,y in zip(expected,bad))
    assert count
    print(name,count)
print('deque',len(list(deque())),'tree',len(trees(24)),'output',sha(out.encode()))
