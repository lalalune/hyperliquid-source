"""Static branch oracle for the synthetic snapshot in oracle.rs."""
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import sys

assert __debug__
image = Path("artifacts/node/115/hl-node").read_bytes()
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True

def imm(va):
    ins = next(cs.disasm(image[va-4096:va-4096+15], va))
    op = ins.operands[-1]
    assert op.type == 2
    return op.imm

def jump(base, tag):
    va = base + tag * 4
    raw = image[va:va+4]
    dest = base + int.from_bytes(raw, 'little', signed=True)
    print(hex(tag), hex(va), raw.hex(), hex(dest))
    return dest

for tag, target in [(0x66, 0x46f2c8e), (0x195, 0x46f12f1)]:
    assert jump(0x7d7b94, tag) == 0x46de4ca
    assert jump(0x7d8c1c, tag) == target

def literal(addr, n):
    data = image[addr:addr+n]
    print(hex(addr), data.hex(), data)
    return data.decode()

prefix = literal(0x445fc0, image[0x445fbf])
suffix = literal(0x445fcd, image[0x445fcc])
bad = literal(0x7de48f, imm(0x46f1303))
invalid = bytearray(imm(0x38e37b0))
for off, va in [(5, 0x38e37c4), (0, 0x38e37d2)]:
    invalid[off:off+8] = imm(va).to_bytes(8, 'little')
base = imm(0x38e3734)
mul = imm(0x38e3746)
limit = imm(0x38e3604)
with open(sys.argv[1], 'w') as f:
    def case(n, key, gas):
        cost = (n << imm(0x38e3613)) + n
        value = 'oog'
        spot = '-'
        if n <= limit and cost + imm(0x38e361b) <= gas:
            if n < 32:
                value = invalid.decode()
            elif key >= base:
                x = key - base
                q = (x * mul) >> imm(0x38e374f)
                side = x - (q + q) * 5
                if side >= imm(0x38e375a):
                    value = prefix + str(key) + suffix
                elif q in (7, 419496729):
                    spot = str(1-side)
                else:
                    value = bad
            elif key <= imm(0x38e37fa) and key < 10001:
                spot = str(key)
            else:
                value = prefix + str(key) + suffix
            if spot != '-' and cost + imm(0x38e3916) <= gas:
                value = str(cost + imm(0x38e3916))
        print(n, key, gas, spot, value, file=f)

    for n in range(limit+2):
        for threshold in (1000+33*n, 2056+33*n):
            for gas in (threshold-1, threshold):
                case(n, 0, gas)
    for key in [*range(10002), *range(base-2, base+1000), *range(2**32-32, 2**32)]:
        case(32, key, 3112)
