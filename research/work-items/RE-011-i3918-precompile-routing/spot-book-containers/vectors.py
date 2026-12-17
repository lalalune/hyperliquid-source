"""Generate sparse little-endian fixtures using node instruction operands."""
import itertools
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM

assert __debug__
raw = Path('artifacts/node/115/hl-node').read_bytes()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True

def operand(va):
    return next(cs.disasm(raw[va-4096:va-4096+15], va)).operands[-1]

def disp(va):
    op = operand(va)
    assert op.type == X86_OP_MEM
    return op.mem.disp

stride = (1 + operand(0x3c11856).mem.scale) << operand(0x3c1185a).imm
level = (1 << operand(0x46df3df).imm) + operand(0x46df3e3).mem.scale
tree = operand(0x46df40c).imm % (1 << 64)
key = operand(0x37c5fa5).imm
edge = disp(0x37c5e40)
length = disp(0x37c5eb3)
base = 0x100000000
vec = 32
data = 128
mask = (1 << 64) - 1

def fixture(i, kinds, fault):
    book = data + i * stride
    last = [0, 1, mask, 481][i]
    m = {vec + disp(0x3c1185e): base + data,
         vec + disp(0x3c1184d): 4,
         book + disp(0x38d27eb): last}
    keys = []
    for j, kind in enumerate(kinds):
        side = book + disp(0x38d279a) + j * disp(0x46df48a)
        start = 2048 + j * 20000
        value = (-1 if not j else 1) * (i+1) * (kind+1)
        if kind in (0, 1):
            value = 0
            header = [tree if kind else 0, 0, 0, 0]
        elif kind <= 5:
            head = kind-2
            header = [4, base + start, head, 3]
            for k in range(4):
                m[start + k * level] = (value if k == head else 900+k) & mask
        else:
            height = [0, 1, 2, 8][kind-6]
            header = [tree, base + start, height, 2 * 6**height - 1]
            for depth in range(height):
                m[start + edge] = base + start + 2048
                m[start + key] = 750
                start += 2048
            m[start + length] = 5 if height else 1
            m[start + key] = value & mask
        if not j:
            if fault == 1: header[2] = 4
            if fault == 2: header[3] = 5
            if fault == 3: header[1] = base-1
            if fault == 4: header[2] = mask
            if fault == 5: m[start + length] = 12
            if fault == 6: m[2048 + edge] = 0
            if fault == 7: header[1] = mask
        for off, val in zip([0, disp(0x46df3d8), disp(0x46df3aa), disp(0x46df3a1)], header):
            m[side + off] = val
        keys.append(value)
    print(base, base+vec, i, *keys, last, fault, *(x for row in sorted(m.items()) for x in row))

for i, a, b in itertools.product(range(4), range(10), range(10)):
    fixture(i, [a, b], 0)
for fault in range(1, 8):
    fixture(1, [3 if fault < 4 else 7, 0], fault)
