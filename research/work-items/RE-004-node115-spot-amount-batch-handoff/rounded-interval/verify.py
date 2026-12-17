"""Static reference for the batch output at +0x50."""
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
for start, end in [(0x63efe40, 0x63efeb1), (0x2a80cb0, 0x2a8113f)]:
    cursor = start
    for i in md.disasm(elf[start-4096:end-4096], start):
        assert cursor == i.address
        ops[cursor] = i
        if (start == 0x63efe40 or 0x2a80d07 <= cursor < 0x2a80d13
                or 0x2a80eac <= cursor < 0x2a8104f):
            print(hex(cursor), i.bytes.hex(), i.mnemonic, *i.op_str.split())
        cursor += i.size
    assert cursor == end


def rip(pc):
    i = ops[pc]
    assert i.reg_name(i.operands[-1].mem.base) == 'rip'
    return pc + i.size + i.disp


slot = rip(0x2a80eba)
assert slot == 0x64e1890
rows = [row for row in struct.iter_unpack('<QQQ', elf[0x6be8:0x6be8+0x163cc8])
        if row[0] == slot]
assert rows == [(slot, 8, 0x63efe40)]
print("RELA", [hex(x) for x in rows[0]])
assert ops[0x2a8104b].op_str == 'qword ptr [rbx + 0x50], rdx'


def constant(pc, fmt='d'):
    va = rip(pc)
    assert 0x430400 <= va < 0xb9ea40
    raw = elf[va:va+8]
    print(hex(pc), hex(va), raw.hex())
    return struct.unpack('<'+fmt, raw)[0]


sign = constant(0x63efe44, 'Q')
bias = constant(0x63efe50)
scale = constant(0x2a80eb2)
limit = constant(0x2a80eef)
split = constant(0x2a80fbb)
last = constant(0x2a80fe0)
assert limit == constant(0x2a80f01) == 2**64 and split == sign == 2**63
assert bias == math.nextafter(.5, 0) and last == math.nextafter(limit, 0)
assert scale == 1000
m = ops[0x2a80ffb].operands[1].imm
assert [ops[pc].operands[1].imm for pc in (0x2a80ff7, 0x2a81008)] == [5, 5]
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
inputs = [bits(x) for x in (0., -0., math.inf, -math.inf, math.nan, sys.float_info.max)]
for x in [split/scale, limit/scale, sys.float_info.max/scale] + [
        (60000*k-.5)/scale for k in range(1, 1025)]:
    inputs.extend(range(bits(x)-4, bits(x)+5))
inputs.extend(rng.getrandbits(64) for _ in range(30000))
cases = [('bits', n, double(n)) for n in inputs]
for center in [1, 2**53, 2**64//60000, 2**64-1]:
    cases.extend(('raw', n, float(n)*60.) for n in range(max(0, center-512), min(2**64, center+513)))
expected = [reference(x) for _, _, x in cases]
stream = ''.join(f'{kind} {n}\n' for kind, n, _ in cases)
out = subprocess.check_output([sys.argv[1]], input=stream.encode())
actual = list(map(int, out.split()))
assert len(actual) == len(expected)
for case, a, e in zip(cases, actual, expected):
    assert a == e, (case, a, e)
print("matched", len(actual), "of", len(expected), hashlib.sha256(out).hexdigest())
for i in [2, 5, 19, 28, 37, len(actual)-1]:
    print(cases[i], actual[i])
for mutant in [dict(delta=0.), dict(multiplier=m-1)]:
    count = sum(reference(x, **mutant) != e for (_, _, x), e in zip(cases, expected))
    print("mutation", mutant, "disagreements", count)
    assert count
