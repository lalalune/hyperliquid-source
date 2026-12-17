import hashlib
import math
import platform
import random
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs

elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, platform.python_version(), cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for start, end in [(0x63efe40, 0x63efeb1), (0x2a81550, 0x2a81a68), (0x2d36860, 0x2d3764c), (0x2d2e170, 0x2d2e979)]:
    cursor = start
    for i in md.disasm(elf[start-4096:end-4096], start):
        assert cursor == i.address
        ops[cursor] = i
        if (start == 0x63efe40 or 0x2a81550 <= cursor < 0x2a81a68
                or 0x2d36a84 <= cursor < 0x2d36b2d or 0x2d37075 <= cursor < 0x2d37137 or 0x2d2e170 <= cursor < 0x2d2e35a):
            print(hex(cursor), i.bytes.hex(), i.mnemonic, *i.op_str.split())
        cursor += i.size
    assert cursor == end


def rip(pc):
    i = ops[pc]
    assert i.reg_name(i.operands[-1].mem.base) == 'rip'
    return pc + i.size + i.disp


slot = rip(0x2a817ca)
assert slot == 0x64e1890
rows = [row for row in struct.iter_unpack('<QQQ', elf[0x6be8:0x6be8+0x163cc8])
        if row[0] == slot]
assert rows == [(slot, 8, 0x63efe40)]
print("RELA", [hex(x) for x in rows[0]])
assert ops[0x2a8197d].op_str == 'qword ptr [rbx + 0x50], rdx'


def constant(pc, fmt='d'):
    va = rip(pc)
    assert 0x430400 <= va < 0xb9ea40
    raw = elf[va:va+8]
    print(hex(pc), hex(va), raw.hex())
    return struct.unpack('<'+fmt, raw)[0]


sign = constant(0x63efe44, 'Q')
bias = constant(0x63efe50)
scale = constant(0x2a817c2)
limit = constant(0x2a81803)
split = constant(0x2a818c9)
last = constant(0x2a818ea)
assert limit == constant(0x2a8189d) == 2**64 and split == sign == 2**63
assert bias == math.nextafter(.5, 0) and last == math.nextafter(limit, 0)
assert scale == 1000
m = ops[0x2a8192a].operands[1].imm
assert [ops[pc].operands[1].imm for pc in (0x2a81926, 0x2a81937)] == [5, 5]
error = m * 1875 - 2**69
assert 0 <= error and error * (2**59-1) < 2**69
print("multiplier", hex(m), "excess", error, "all u64 division bound passed")


def bits(x):
    return struct.unpack('<Q', struct.pack('<d', x))[0]


def double(n):
    return struct.unpack('<d', struct.pack('<Q', n))[0]


def cvtt(x):
    return int(x) if -split <= x < split else -sign


def reference(value, delta=bias, multiplier=m):
    x = value * scale
    r = bits(x + math.copysign(delta, x))
    exponent = (r >> 52) & 2047
    if exponent <= 0x432:
        mask = sign if exponent < 1023 else -(1 << (1075-exponent))
        r &= mask
    y = double(r)
    if r & (sign-1) > 0x7fefffffffffffff:
        y = 0.
    y = min(limit, max(0., y))
    a = cvtt(y)
    merged = (a | ((a >> 63) & cvtt(y - split))) % 2**64
    n = merged if y <= last else 2**64-1
    return ((n >> 5) * multiplier) >> 69


rng = random.Random(3908)
assert ops[0x2d37132].operands[0].imm == 0x2d2e170
assert ops[0x2d2e2d4].operands[0].imm == 0x2a81550
assert ops[0x2d2e2b0].mnemonic == 'xorps' and ops[0x2d2e2b3].disp - ops[0x2d2e2cf].disp == 48
assert ops[0x2a81818].operands[0].imm == 0x2a818b2
assert ops[0x2a8185c].mnemonic == 'jb'
assert ops[0x2a8199a].operands[-1].imm == 2
# Symbolic byte origins in the two stack frames.
stack = [-1]*1300
stack[528:592] = range(64)
for load,store in [(0xaac,0xab4),(0xabc,0xac4),(0xacc,0xad4),(0xadc,0xae4),
                   (0xaec,0xaf4),(0xafc,0xb04),(0x10c9,0x10d9),(0x10d1,0x10e1),(0x10e9,0x10f1)]:
    src,dst = ops[0x2d36000+load],ops[0x2d36000+store]
    size = src.operands[1].size
    assert size == dst.operands[0].size and src.operands[0].reg == dst.operands[1].reg
    stack[dst.disp:dst.disp+size] = stack[src.disp:src.disp+size]
assert stack[528:568] == list(range(24,64))
for load,store in [(0x272,0x279),(0x275,0x27e),(0x286,0x28a)]:
    assert ops[0x2d2e000+load].disp == ops[0x2d2e000+store].disp-112
print('caller origins', stack[528:568])
assert rip(0x2a81754) == rip(0x2a817aa) == 0x60d448
assert rip(0x2a81886) == 0x5ed748
qty,price = [struct.unpack_from('<256d',elf,rip(pc)) for pc in [0x2a81754,0x2a81886]]
fixed = constant(0x2a8191e)
assert fixed == 10**8
for table in qty,price:
    print('table',hashlib.sha256(struct.pack('<256d',*table)).hexdigest())


def oracle(v, eager=False, wrong=False):
    batch,pair,a,t,p,_,_,b,c,base,quote,x,y,tag,side = v
    if batch:
        if tag != 418 or side != 2:
            return 'skip'
        b = c = 0
    if pair:
        return 'PairIndex'
    if (a or b) and base >= 2:
        return 'TokenIndex'
    if p or eager:
        if quote >= 2 or base >= 2:
            return 'TokenIndex'
        if y < x:
            return 'DecimalScale'
    # Reconstruct the two unpacked binary64 lanes before addition.
    def unsigned(n):
        return float(n >> 32)*4294967296.0 + (n & 0xffffffff)
    output = [int(bool(p)), bits(unsigned(p)/price[y-x]) if p else 0,
              bits(unsigned(a)/qty[x]),bits(unsigned(b)/qty[x]),
              bits(unsigned(c)/(qty[x] if wrong else fixed)),reference(double(t))]
    return ' '.join(map(str,output))


rows = []
for j in range(8192):
    x,y = j%256, (j//256*31+j)%256
    if j < 512:
        x,y = (0,j%256) if j < 256 else (j%256,255)
    row = [int(j >= 512 and j%2),0,rng.getrandbits(64),rng.getrandbits(64),
           rng.getrandbits(64),0,0,rng.getrandbits(64),rng.getrandbits(64),0,1,x,y,418,2]
    if j >= 512:
        if j%3 == 0: row[4] = 0
        if j%5 == 0: row[2] = 0
        if j%7 == 0: row[9] = 2
        if j%11 == 0: row[10] = 2
        if j%13 == 0: row[1] = 2**64-1
        if j%17 == 0: row[14] = 1
        if j%19 == 0: row[13] = 0
    rows.append(row)
for batch in (0,1):
    for v in (0,1,2**53+1,2**63,2**64-1):
        for t in (59.9995,120.,math.nan,math.inf,-1.,2**64/1000):
            rows.append([batch,0,v,bits(t),v,0,0,v,v,0,1,1,3,418,2])
            rows.append([batch,0,0,bits(t),0,0,0,v,v,2,2,1,0,418,2])
data = ''.join(' '.join(map(str,row))+'\n' for row in rows)
actual = subprocess.check_output([sys.argv[1]],input=data,text=True)
expected = list(map(oracle,rows))
assert actual.splitlines() == expected
for key in ['skip','PairIndex','TokenIndex','DecimalScale']:
    print(key,expected.count(key))
for control in [{'eager':True},{'wrong':True}]:
    errors = sum(oracle(row,**control)!=out for row,out in zip(rows,expected))
    assert errors
    print('control',control,errors)
print('matched',len(rows),'of',len(rows),hashlib.sha256(actual.encode()).hexdigest())
