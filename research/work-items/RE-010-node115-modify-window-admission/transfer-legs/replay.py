"""Static dataflow over the two transfer prefixes. No target execution."""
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


w = Path('work/legs3919')
outer = decode(0x55806e0)
restore = decode(0x54e11c0)
for pc,i in outer.items():
    if 0x55808b2 <= pc < 0x5580cab:
        listing(i)
for i in restore.values():
    listing(i)

def edge(pc, mnemonic='call'):
    i = outer[pc]
    assert i.mnemonic == mnemonic and i.operands[0].type==X86_OP_IMM
    return i.operands[0].imm

def rip(pc):
    i = outer[pc]
    return pc+i.size+i.operands[-1].mem.disp

apply,dispose = edge(0x5580982),edge(0x5580c37)
assert edge(0x5580a08)==apply and edge(0x5580bc1)==min(restore)
assert edge(0x5580900)==0x5588940
for addr in [apply,dispose,edge(0x5580900)]:
    decode(addr)
rels = sp.check_output(['readelf','-Wr',node],text=True)
for a,b in [(0x5580b02,0x5580bd0),(0x5580b25,0x5580bf0)]:
    assert rip(a)==rip(b)
    line = next(s for s in rels.splitlines() if s.startswith(f'{rip(a):016x} '))
    assert 'RELATIVE' in line and int(line.split()[-1],16) in fde
    print(line)
ro = next(s.split() for s in sp.check_output(['objdump','-h',node],text=True).splitlines()
          if ' .rodata ' in s)
for addr,label in [(rip(0x5580b11),b'move_token to_spot: '),(rip(0x5580bdc),b'move_token from_spot: ')]:
    pos = addr-int(ro[3],16)+int(ro[5],16)
    raw = image[pos:pos+len(label)+3]
    assert raw==bytes([len(label)])+label+b'\xc0\0'
    print(hex(addr),raw.hex(),label)
msg = bytearray(14)
for pc,idx in [(0x5580a57,6),(0x5580a65,0)]:
    msg[idx:idx+8]=outer[pc].operands[1].imm.to_bytes(8,'little')
assert msg==b'token mismatch'
print(msg)
# Bind both PLT32 symbols from independent calls in the outer function.
obj = w/'a.o'
def body(file):
    sp.run(['objcopy','-O','binary','-j','.text.restore' if file==obj else '.text',file,w/'body'],check=True)
    return (w/'body').read_bytes()

raw = body(obj)
target = b''.join(i.bytes for i in restore.values())
assert len(raw)==len(target)==150
print('unlinked',sha(raw),raw.hex())
print('target',sha(target),target.hex())
delta = [n for n,(a,b) in enumerate(zip(raw,target)) if a!=b]
assert set(delta)<=set(range(33,37))|set(range(138,142))
print('unlinked differing offsets',delta)
for change in (0,1):
    sp.run(['ld','-e','restore','-Ttext=0x54e11c0',f'--defsym=apply={apply+change}',
            f'--defsym=dispose={dispose}',obj,'-o',w/'linked'],check=True)
    linked = body(w/'linked')
    assert len(linked)==150 and (linked==target)==(change==0)
    print('apply adjustment',change,'linked',sha(linked),'equal bytes',
          sum(a==b for a,b in zip(linked,target)),linked.hex())

def imm(pc):
    return outer[pc].operands[-1].imm
assert [outer[p].mnemonic for p in (0x5580905,0x5580908,0x558090c,0x558090f)]==['cmp','cmovae','test','cmove']
assert edge(0x5580916,'je')==0x5580a23
assert edge(0x5580925,'je')==0x558099a and edge(0x55809a5,'je')==0x5580a1d
assert edge(0x558092e,'jae')==0x5580c41 and edge(0x55809b6,'jae')==0x5580c7f
assert edge(0x558095d,'jne')==edge(0x55809e5,'jne')==0x5580a43
assert edge(0x5580991,'jne')==0x5580a8e and edge(0x5580a17,'jne')==0x5580b49
assert imm(0x5580a72)==imm(0x5580b3e)==imm(0x5580c10)==0x17d
assert imm(0x5580987)==imm(0x5580a0d)==imm(0x5580a2b)==0x1a2
assert outer[0x5580a02].op_str=='r8d, r8d' and outer[0x5580a02].mnemonic=='xor'
assert restore[0x54e11c0].operands[-1].imm==1
assert restore[0x54e11c4].operands[0].imm==0x54e1255
assert restore[0x54e11e0].operands[0].imm==apply
assert restore[0x54e1249].operands[0].imm==dispose

def reduce_path(av,flag,limit,s,d,mask,mutation=False):
    # Manual CFG reduction. Each fixture supplies the bounds, token comparison
    # and statuses. The trace includes row reads as well as helper calls.
    amount = av if limit>=av else limit
    if flag & imm(0x558090c)==0:
        amount = av
    events=[]
    def trace(label):
        return label+' '+','.join(events)
    if not amount:
        return trace('ok0')
    if s:
        events.append('read4')
        if s==1: return trace('bounds')
        if s==2: return trace('mismatch')
        events.append(f'4.{imm(0x558096b)}.{amount}')
        if 418+(mask&1)!=imm(0x5580987):
            return trace('to419')
    if d:
        events.append('read9')
        if d==1: return trace('bounds')
        if d==2: return trace('mismatch')
        events.append(f'9.0.{amount}')
        if 418+(mask&2)!=imm(0x5580a0d):
            if bool(s)!=mutation:
                events.append(f'4.0.{amount}')
            return trace('from420')
    return trace(f'ok{amount}')

rows = sp.check_output([w/'probe'],text=True).splitlines()
assert len(rows)==2304
mutations = restored = 0
for row in rows:
    *fields,actual = row.split(' ',6)
    args=list(map(int,fields))
    assert reduce_path(*args)==actual,row
    mutations += reduce_path(*args,mutation=True)!=actual
    restored += '4.0.' in actual
assert mutations and restored
print('cases',len(rows),'restoration calls',restored,'inverted source predicate mismatches',mutations)
print('trace sha256',sha(('\n'.join(rows)+'\n').encode()))
