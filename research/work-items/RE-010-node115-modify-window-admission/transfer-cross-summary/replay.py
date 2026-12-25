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

w = Path('work/cross3919')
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


summary = decode(0x3beb980)
position = decode(0x448b800)
for i in [*summary.values(), *position.values()]:
    listing(i)
binding(summary[0x3bebbaf], 0x448b800)
for pc in [0x3bebc68, 0x3bebc7f, 0x3bebcab, 0x3bebcf9]:
    binding(summary[pc], 0x4524e40)
assert risk[0x447c41f].bytes.hex() == '31d2'
mode = caller[0x5588a23].operands[1].imm
table = rip(position[0x448b837], 1)
entries = data(table, 20)
print('table',hex(table),entries.hex())
def branch(blob, m):
    return table + struct.unpack_from('<i', blob, 4*m)[0]

assert mode == 4 and branch(entries, mode) == 0x448b868
assert branch(entries[:16]+entries[4:8], mode) == 0x448b847
magic = summary[0x3bebb56].operands[1].imm
shift = 64 + summary[0x3bebb63].operands[1].imm
period = summary[0x3bebb67].operands[2].imm
print('mode',mode,hex(branch(entries,mode)),hex(magic),shift,period)
assert period == 10000
L = 1 << 63
def signed(bits):
    return ((bits+L) & M) - L


def model(case, uncapped=False):
    balance, cap, prices, rows = case
    a, b, c, trace = balance, 0, 0, ''
    for asset, tag, lev, size in rows:
        if tag:
            continue
        idx = asset - ((asset*magic) >> shift)*period
        if idx >= len(prices):
            err = f'OracleBounds({idx})'
            return f'{err} Err({err}) 0:{trace}'
        p = prices[idx]
        prod = p*size
        if p >= L or signed(prod) != prod:
            return f'InvalidProduct Err(InvalidProduct) 0:{trace}'
        neg = (-prod) & M
        magnitude = (prod & M) if neg >= L else neg
        divisor = lev if uncapped or cap >= lev else cap
        q = magnitude//divisor
        tmp = signed(a+prod)
        if tmp != a+prod:
            trace += 'V'
            tmp = L-1 if tmp < 0 else -L
        a = tmp
        b += q
        if b > M:
            b = M
            trace += 'U'
        c += magnitude
        if c > M:
            c = M
            trace += 'G'
    prefix = f'{a} {b} {c} {balance} '
    if b >= L:
        return prefix + f'Err(Conversion(Summary)) 0:{trace}'
    for label, sub in [('A', b), ('B', 101)]:
        a -= sub
        if a < -L:
            a = -L
            trace += label
    return prefix + f'Ok({a}) 1:{trace}'


cases = [(17, 1, [], []), (0, 1, [], [(M,1,1,1)]),
         (0, 1, [], [(M,0,1,1)]), (3, 2, [1]*10000, [(M,0,3,18),(9999,0,1,-2)])]
for cap, lev, price, size, seed in itertools.product(
        [1,2,17,255], [1,3,17,256,2**32-1], [0,1,2,2**32-1,2**32,L-1,L,M],
        [-L,-L+1,-3,-1,0,1,2,3,L-1], [-L,-1,0,L-1]):
    cases.append((seed,cap,[price],[(1,1,1,-L),(10000,0,lev,size)]))
for cap, a, b, c in itertools.product([1,2,255], *([[-L,-L+1,-1,0,1,L-1]]*3)):
    cases.append((5,cap,[1],[(0,0,1,a),(10000,0,1,b),(20000,0,1,c)]))
def line(case):
    v,cap,p,rows = case
    return ' '.join(map(str, [v,cap,len(p),*p,*itertools.chain(*rows)]))+'\n'


stdin = ''.join(map(line,cases))
results = sp.check_output([w/'probe'], input=stdin, text=True).splitlines()
assert len(results) == len(cases)
wrong = 0
for j,(case,out) in enumerate(zip(cases,results)):
    expected = model(case)
    assert out == expected,(j,expected,out)
    wrong += model(case, True) != out
    if j in [0,1,2,3,len(cases)-216,len(cases)-1]:
        print('sample',j,out)
assert wrong > 0
print('cases',len(cases),'matched',len(results),'uncapped differences',wrong)
print('input/output SHA256',sha(stdin.encode()),sha(('\n'.join(results)+'\n').encode()))
