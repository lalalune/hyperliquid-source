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
for start, end, ranges in [
    (0x22e5090, 0x22e537d, [(0x22e5277,0x22e52a6)]),
    (0x2d36860, 0x2d3764c, [(0x2d36871,0x2d36880), (0x2d368f0,0x2d368f4),
                            (0x2d36a3c,0x2d36b2d),(0x2d36d3d,0x2d36e47)]),
    (0x2a80cb0, 0x2a8113f, [(0x2a80cc1,0x2a80d2e),(0x2a8100c,0x2a81091)])]:
    cursor = start
    for i in md.disasm(elf[start-4096:end-4096], start):
        assert cursor == i.address
        ops[cursor] = i
        if any(lo <= cursor < hi for lo,hi in ranges):
            print(hex(cursor), i.bytes.hex(), i.mnemonic, *i.op_str.split())
        cursor += i.size
    assert cursor == end
assert ops[0x2d36e42].operands[0].imm == 0x2a80cb0
assert ops[0x2d36b27].operands[0].imm == 0x2d36d3d
assert ops[0x2d36d4d].operands[0].imm == 0x2d36d71
assert ops[0x2a81044].mnemonic == 'xorps'


def signed(n, bits):
    sign = 1 << (bits-1)
    return (n & (sign-1)) - (n & sign)


def imm(addr):
    return ops[0x2d36000+addr].operands[-1].imm


# Preserve the native multiply-high divisions and signed shifts, including
# the nonpositive-year branch. Rust uses Gregorian floor divisions instead.
def reference(packed, seconds, nanos):
    year = signed(packed,32) >> imm(0xd43)
    edx = year + ops[0x2d36d46].disp
    esi = 0
    if year <= 0:
        esi = (((imm(0xd4f)-year)*imm(0xd56)) >> imm(0xd5d)) + 1
        edx += esi*imm(0xd63)
        esi *= signed(imm(0xd6b),32)
    edi = ((packed >> imm(0xd75)) & imm(0xd78)) + esi
    esi = signed(edx * imm(0xd80),32) >> imm(0xd86)
    rdx = edx * imm(0xd8c)
    edx = (rdx >> imm(0xd9a)) + ((rdx % 2**64) >> imm(0xd96))
    day = signed((edx >> imm(0xda3)) + edi - edx + esi + imm(0xdaa),32)
    partial = (nanos*imm(0xdc1)) >> imm(0xdc8)
    return max(0, (day*imm(0xdb3)+seconds)*imm(0xdcc)+partial)


def output(ms, flags, context):
    # Start with the validated argument projection from dual-divisor-consumer.
    arg = bytearray(84)
    arg[48:51] = flags.to_bytes(4,'little')[:3]
    base = ops[0x2d36e3d].disp
    struct.pack_into('<Q', arg, ops[0x2d36e27].disp-base, ms)
    for load, store in [(0x2d36deb,0x2d36df0),(0x2d36ddf,0x2d36de4)]:
        pos = ops[store].disp-base
        src = ops[load].disp
        n = ops[store].operands[0].size
        arg[pos:pos+n] = context[src:src+n]
    out = bytearray([0xaa]*119)
    pos = ops[0x2a81047].disp
    out[pos:pos+ops[0x2a81047].operands[0].size] = bytes(16)
    struct.pack_into("<Q", out, ops[0x2a8104b].disp, 2)  # 120 seconds
    stack = {}
    for load, store in [(0x2a80cec,0x2a80cf1),(0x2a80cfe,0x2a80d03),
                        (0x2a80d13,0x2a80d18),(0x2a80d25,0x2a80d29)]:
        src = ops[load].disp
        stack[ops[store].disp] = arg[src:src+ops[store].operands[0].size]
    for load, store in [(0x2a81032,0x2a81037),(0x2a8104f,0x2a81054),
                        (0x2a81057,0x2a8105c),(0x2a8105f,0x2a81064)]:
        pos = ops[store].disp
        out[pos:pos+ops[store].operands[0].size] = stack[ops[load].disp]
    for load, store in [(0x2a81022,0x2a81027),(0x2a8102b,0x2a8102f)]:
        pos = ops[store].disp
        src = ops[load].disp
        n = ops[store].operands[0].size
        out[pos:pos+n] = arg[src:src+n]
    return out[64:].hex()


import random
rng = random.Random(3908)
cases = [(y << 13 | d << 4 | f, s, n)
         for y in [-262144,-400,0,1,1900,1969,1970,2000,2100,2400,262143]
         for d in [0,1,59,60,365,366,511] for f in [0,15]
         for s in [0,86399,86400,2**32-1]
         for n in [0,999999,1000000,999999999,1999999999,2**32-1]]
cases += [tuple(rng.getrandbits(32) for _ in range(3)) for _ in range(6000)]
rows, expected = [], []
rounded = swapped = 0
for packed, s, n in cases:
    packed &= 0xffffffff
    flags = rng.getrandbits(24)
    context = rng.randbytes(20)
    rows.append(' '.join(map(str, [packed,s,n,flags,*context])))
    ms = reference(packed,s,n)
    answer = output(ms,flags,context)
    expected.append(answer)
    rounded += ms != reference(packed,s,0) + (n+500000)//1000000 if ms else 0
    swapped += answer[-6:] != flags.to_bytes(3,'little').hex()
raw = ('\n'.join(rows)+'\n').encode()
out = subprocess.check_output([sys.argv[1]],input=raw)
got = out.decode().splitlines()
assert len(got) == len(expected)
for j,(a,b) in enumerate(zip(got,expected)):
    assert a == b, (rows[j],a,b)
assert rounded and swapped
print('matched',len(got),'rounding mismatch on positive results',rounded,
      'unrotated mismatch',swapped,'input/output sha256',
      hashlib.sha256(raw).hexdigest(),hashlib.sha256(out).hexdigest())
