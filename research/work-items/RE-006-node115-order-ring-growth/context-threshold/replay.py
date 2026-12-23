"""Offline #115 operand comparison. No target instruction execution."""
import math
import random
import struct
import subprocess
import sys

import book_insert_ring_115 as b
import capstone

image = b.load_image()
print(b.SHA256)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def window(start, end, lo, hi):
    assert image.exact_fde(start) == (start, end)
    pos = image.offset(start)
    ins = [i for i in decoder.disasm(image.blob[pos:pos+end-start], start)
           if lo <= i.address < hi]
    assert ins[0].address == lo and ins[-1].address + ins[-1].size == hi
    print("FDE", hex(start), hex(end))
    for i in ins:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    return {i.address: i for i in ins}


ops = window(0x518e690, 0x518f039, 0x518e690, 0x518e870)
ops.update(window(0x63efe40, 0x63efeb1, 0x63efe40, 0x63efeb1))
for owner, call in [(0x5911890, 0x5911929), (0x5911b30, 0x5911bc9)]:
    assert window(owner, image.exact_fde(owner)[1], call, call+5)[call].op_str == "0x518e690"


def rip(addr):
    op = ops[addr]
    return addr + op.size + struct.unpack("<i", op.bytes[-4:])[0]


slot = rip(0x518e71b)
rel = [r for r in image.relocations() if r[0] == slot]
print("rela", rel)
assert rel == [(0x64e1890, 8, 0x63efe40, 0)]


def bits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def real(n):
    return struct.unpack("<d", struct.pack("<Q", n))[0]


def literal(addr, expected):
    va = rip(addr)
    val, = struct.unpack_from("<Q", image.blob, image.offset(va))
    print(hex(va), hex(val))
    assert val == bits(expected)
    return real(val)


scale = literal(0x518e713, 1000.)
sign = bits(literal(0x63efe44, -0.))
bias = bits(literal(0x63efe50, math.nextafter(.5, 0)))
upper = literal(0x518e76f, 2.**64)
split = literal(0x518e825, 2.**63)
last = literal(0x518e840, math.nextafter(upper, 0))


def cvtt(x):
    return int(x) % 2**64 if -split <= x < split else sign


def offset(n, delta=bias):
    x = real(n) * scale
    word = bits(x + real(delta | (bits(x) & sign)))
    exp = (word >> 52) & 2047
    if exp <= 1074:
        word &= sign if exp < 1023 else (-1 << (1075-exp))
    if word & (sign-1) >= 0x7ff0000000000000:
        return 0
    y = min(upper, max(0., real(word)))
    low = cvtt(y)
    converted = low | (cvtt(y-split) if low & sign else 0)
    return 2**64-1 if y > last else converted


def limit(p, sec, sub):
    year = (p if p < 2**31 else p-2**32) >> 13
    c = 0 if year > 0 else 1 + ((1-year)*0x51eb851f >> 39)
    y = year + c*400 - 1
    h = y*0x51eb851f >> 37
    days = (1461*y >> 2) - h + (h >> 2) - c*146097 + ((p >> 4) & 511) - 719163
    return max(0, (days*86400 + sec)*1000 + (sub*0x431bde83 >> 50))


rng = random.Random(3915)
inputs = [e << 52 | m for e in range(4096) for m in (0, 1, 2**52-1, rng.getrandbits(52))]
for center in [.0005, .0015, 2**52/1000, split/1000, upper/1000, sys.float_info.max/1000]:
    inputs.extend(range(bits(center)-16, bits(center)+17))
cases = [(rng.getrandbits(32), rng.getrandbits(32), rng.getrandbits(32), n) for n in inputs]
data = ''.join('%d %d %d %d\n' % row for row in cases)
observed = subprocess.check_output([sys.argv[1]], input=data, text=True).splitlines()
expected = [f"{limit(p,s,t)} {offset(n)}" for p,s,t,n in cases]
assert observed == expected
bad = sum(offset(n, bits(.5)) != offset(n) for n in inputs)
assert bad and offset(bits(sys.float_info.max)) == 0 and offset(bits(upper/1000)) == 2**64-1
print("matched", len(cases), "wrong bias mismatches", bad)
