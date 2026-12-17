import hashlib
import platform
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
import random
from struct import pack

base = 0x2d36000
cursor = base + 0x860
for i in md.disasm(elf[cursor-4096:0x2d3764c-4096], cursor):
    assert cursor == i.address
    k = cursor-base
    ops[k] = i
    if k in (0x879,0x8f0,0x8f4,0x8f8) or any(a <= k < b for a,b in [
        (0xa3c,0xa51),(0xa84,0xaac),(0xb0c,0xb2d),(0xe32,0xf68)]):
        print(hex(cursor), i.bytes.hex(), i.mnemonic, i.op_str)
    cursor += i.size
assert cursor == 0x2d3764c
assert ops[0xe42].operands[0].imm == 0x2a80cb0
assert ops[0xa96].operands[0].imm == base+0xc77
assert ops[0xb27].operands[0].imm == base+0xd3d
assert ops[0xb1d].mnemonic == 'cmovne'
assert ops[0xf43].operands[-1].imm == ops[0xf56].operands[-1].imm == 712
assert ops[0xf5b].address + 6 + ops[0xf5b].disp == 0x64df508
assert ops[0xf4e].disp == 528
assert ops[0xf64].disp == 16
moves = [i for k,i in ops.items() if 0xe7e <= k < 0xefe]
assert len(moves) == 16


def project(row, shift=0):
    seq, _, side, first, amount, second, flags, date, sec, ns = row[:10]
    context = bytes(row[10:30])
    # Prior scalar projection at rsp+144. Keep all excluded bytes poisoned.
    stack = bytearray([165])*1240
    def put(offset, data):
        stack[offset:offset+len(data)] = data
    put(144, pack('<Qd', bool(second), float(second)/100))
    put(184, pack('<dB', float(first)/100, side & 1))
    put(200, pack('<d16xQQ', float(amount)/10, 2, sec*1000+ns//1000000))
    put(240, context + pack('<I',flags)[2:3] + pack('<I',flags)[:2])
    for load,store in zip(moves[:4]+moves[8::2],moves[4:8]+moves[9::2]):
        assert load.operands[0].reg == store.operands[1].reg
        width = load.operands[1].size
        assert width == store.operands[0].size
        put(store.disp+shift, stack[load.disp:load.disp+width])
    put(ops[0xf1c].disp, pack('<Q', ops[0xf1c].operands[-1].imm))
    marker = ops[0xefe].operands[-1].imm + ops[0xf08].operands[-1].imm
    put(ops[0xf0c].disp, pack('<Q', marker % 2**64))
    put(ops[0xf14].disp, pack('<Q',seq))
    for k,x in zip([0xe64,0xe70,0xe77],[date,sec,ns]):
        put(ops[k].disp,pack('<I',x))
    put(ops[0xe58].disp, context[:16])
    put(ops[0xe4c].disp, context[16:])
    return stack[528:].hex()


rng = random.Random(3908)
lines, expected = [], []
n = shifted = wrapped = 0
limit = 2**64-1
for j in range(2048):
    seq = [0,limit,limit-1,rng.getrandbits(64)][j%4]
    tag = 0 if j%17 == 0 else 418
    side = j%256
    row = [seq,tag,side,rng.getrandbits(64),rng.getrandbits(64),
           rng.getrandbits(64) if j%3 else 0,rng.getrandbits(24),
           (1970<<13)+16+j%16,rng.getrandbits(32),rng.getrandbits(32),
           *rng.randbytes(20),int(j%19 == 0)]
    lines.append(' '.join(map(str,row)))
    value = 'skip'
    if tag == ops[0xa91].operands[-1].imm:
        seq = (seq+1)&limit
        if not seq:
            wrapped += 1
            seq = limit
        if side != ops[0xb25].operands[-1].imm:
            value = 'stop'
            if not row[-1]:
                n += 1
                value = project(row)
                shifted += project(row,1) != value
    expected.append(f'{seq} {n} {value}')
actual = subprocess.check_output([sys.argv[1]],input='\n'.join(lines)+'\n',text=True)
assert actual.splitlines() == expected
assert shifted == n and wrapped > 0
print('matched',len(lines),'entries',n,'shift failures',shifted,'wrap failures',wrapped,
      hashlib.sha256(actual.encode()).hexdigest())
