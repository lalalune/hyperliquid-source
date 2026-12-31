import math, struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]

class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")

def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out

def dbits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def dval(b): return struct.unpack("<d", struct.pack("<Q", b))[0]

def reduce_lane(bits, mode):
    if (bits >> 52) & 0x7FF == 0x7FF:
        return bits | (1 << 51) if bits & ((1 << 52) - 1) else bits
    x = dval(bits)
    if x == 0.0: return bits
    if abs(x) >= 4503599627370496.0: return 0
    if mode == 1: r = math.floor(x)
    elif mode == 2: r = math.ceil(x)
    elif mode == 3: r = math.trunc(x)
    else: r = round(x)
    return dbits(x - float(r))

SRC = [dbits(1.7), dbits(-1.7), dbits(2.5), dbits(-2.5)]
OLD = [0xA0A0A0A0A0A0A0A0, 0xB1B1B1B1B1B1B1B1, 0xC2C2C2C2C2C2C2C2, 0xD3D3D3D3D3D3D3D3]
def model(src, old, mask, z, mode):
    out = []
    for i in range(4):
        if mask >> i & 1: out.append(reduce_lane(src[i], mode))
        elif z: out.append(0)
        else: out.append(old[i])
    return packq(out)

class MaskedReg256DestAbove15Vreducepd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0xFD, 0x2A, 0x56, 0xCC, 0x05], 17, ("x", 4), 2 | 5 << 4, 7), ([0x62, 0x23, 0xFD, 0xAF, 0x56, 0xFC, 0x03], 31, ("x", 20), 7 | 1 << 3 | 3 << 4, 7), ([0x62, 0xE3, 0xFD, 0x29, 0x56, 0xC0, 0x01], 16, ("x", 0), 1 | 1 << 4, 7), ([0x62, 0xE3, 0xFD, 0xAA, 0x56, 0xCC, 0x00], 17, ("x", 4), 2 | 1 << 3, 7), ([0x62, 0x83, 0xFD, 0x2A, 0x56, 0xCF, 0x02], 17, ("x", 31), 2 | 2 << 4, 7), ([0x62, 0x23, 0xFD, 0x2B, 0x56, 0xC0, 0x04], 24, ("x", 16), 3 | 4 << 4, 7), ([0x62, 0x43, 0xFD, 0xAD, 0x56, 0xC9, 0xFF], 25, ("x", 9), 5 | 1 << 3 | 0xFF << 4, 7), ([0x62, 0xA3, 0xFD, 0x2E, 0x56, 0xE1, 0x10], 20, ("x", 17), 6 | 0x10 << 4, 7), ([0x62, 0xA3, 0xFD, 0x2A, 0x56, 0xC9, 0x00], 17, ("x", 17), 2, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vreducepd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0xFD, 0x2A, 0x56, 0xCC, 0x05]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0x7D), (2, 0xF5), (2, 0xFC), (2, 0xFE), (2, 0xFF), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x3, 0xC, 0x6, 0xFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 4: packq(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x56, 0xCC, 0x00]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packq(OLD) | (0xFF << 256), 4: packq(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0xAA, 0x56, 0xCC, 0x00]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1, 0), hex(mask))
                for mode in range(4):
                    m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 4: packq(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x56, 0xCC, mode]))
                    self.assertEqual(m.zmm[17], model(SRC, OLD, 0xF, 0, mode), mode)
                pos = [dbits(v) for v in (0.5, 1.5, 2.5, 3.5)]
                neg = [dbits(v) for v in (-0.5, -1.5, -2.5, -3.5)]
                expect = {0: ([0.5, -0.5, 0.5, -0.5], [-0.5, 0.5, -0.5, 0.5]),
                          1: ([0.5, 0.5, 0.5, 0.5], [0.5, 0.5, 0.5, 0.5]),
                          2: ([-0.5, -0.5, -0.5, -0.5], [-0.5, -0.5, -0.5, -0.5]),
                          3: ([0.5, 0.5, 0.5, 0.5], [-0.5, -0.5, -0.5, -0.5])}
                for mode in range(4):
                    for src, exp in ((pos, expect[mode][0]), (neg, expect[mode][1])):
                        m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 4: packq(src)})
                        m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x56, 0xCC, mode]))
                        self.assertEqual([dval((m.zmm[17] >> (64*i)) & ((1<<64)-1)) for i in range(4)], exp, (mode, exp))
                s = [dbits(float("inf")), dbits(float("-inf")), 0x7FF4000000000001, dbits(-0.0)]
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 4: packq(s)})
                m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x56, 0xCC, 0x00]))
                self.assertEqual(m.zmm[17], packq([dbits(float("inf")), dbits(float("-inf")), 0x7FFC000000000001, dbits(-0.0)]))
                s = [0xFFF8000000000002, dbits(0.0), dbits(9007199254740992.0), dbits(0.25)]
                m = machine(mod, k={2: 0xF}, ymm={17: packq(OLD), 4: packq(s)})
                m.step(dec(mod, [0x62, 0xE3, 0xFD, 0x2A, 0x56, 0xCC, 0x01]))
                self.assertEqual(m.zmm[17], packq([0xFFF8000000000002, dbits(0.0), 0, dbits(0.25)]))
                m = machine(mod, k={2: 0xA}, ymm={17: packq(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0xFD, 0x2A, 0x56, 0xC9, 0x03]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xA, 0, 3))
                m = machine(mod, k={5: 0x9}, ymm={25: packq(OLD), 9: packq(SRC)})
                m.step(dec(mod, [0x62, 0x43, 0xFD, 0xAD, 0x56, 0xC9, 0x03]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0x9, 1, 3))
if __name__ == "__main__": unittest.main()
