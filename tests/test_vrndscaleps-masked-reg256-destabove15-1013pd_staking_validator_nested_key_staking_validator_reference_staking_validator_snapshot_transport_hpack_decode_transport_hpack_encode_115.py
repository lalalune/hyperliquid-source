import sys, unittest, struct, math
from fractions import Fraction
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
MODULES = [staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115]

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

def fbits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC = [fbits(v) for v in (0.5, 1.5, 2.5, -0.5, -1.5, 3.4, -3.6, 123.75)]
OLD = [0xA0000000 + i for i in range(8)]
def rnd(bits, mode):
    exp = (bits >> 23) & 0xFF
    if exp == 0xFF:
        return bits | 0x400000 if bits & 0x7FFFFF else bits
    x = struct.unpack("<f", struct.pack("<I", bits))[0]
    if x == 0.0: return bits
    fx = Fraction(x)
    if mode == 1: n = math.floor(fx)
    elif mode == 2: n = math.ceil(fx)
    elif mode == 3: n = int(fx)
    else:
        fl = math.floor(fx); frac = fx - fl
        n = fl + 1 if frac > Fraction(1, 2) or (frac == Fraction(1, 2) and fl % 2) else fl
    if n == 0: return bits & 0x80000000
    return fbits(float(n))
def model(src, old, mask, z, imm):
    return packd([rnd(src[i], imm & 0xF) if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])

class MaskedReg256DestAbove15Vrndscaleps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0x7D, 0x2A, 0x08, 0xCC, 0x05], 17, ("x", 4), 2 | 0x05 << 4, 7), ([0x62, 0xA3, 0x7D, 0xAA, 0x08, 0xCC, 0x83], 17, ("x", 20), 2 | 1 << 3 | 0x83 << 4, 7), ([0x62, 0x23, 0x7D, 0x2F, 0x08, 0xFB, 0x04], 31, ("x", 19), 7 | 0x04 << 4, 7), ([0x62, 0xE3, 0x7D, 0x29, 0x08, 0xC0, 0x00], 16, ("x", 0), 1, 7), ([0x62, 0xA3, 0x7D, 0x2A, 0x08, 0xC9, 0x02], 17, ("x", 17), 2 | 0x02 << 4, 7), ([0x62, 0x83, 0x7D, 0x2A, 0x08, 0xCF, 0x03], 17, ("x", 31), 2 | 0x03 << 4, 7), ([0x62, 0x23, 0x7D, 0x2B, 0x08, 0xC0, 0x01], 24, ("x", 16), 3 | 0x01 << 4, 7), ([0x62, 0x43, 0x7D, 0xAD, 0x08, 0xC9, 0x00], 25, ("x", 9), 5 | 1 << 3, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vrndscaleps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0x7D, 0x2A, 0x08, 0xCC, 0x05]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0xFD), (2, 0x7C), (2, 0x7E), (2, 0x7F), (2, 0x75), (2, 0x3D), (3, 0x0A), (3, 0x6A), (3, 0x4A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0x09), (4, 0x07), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for imm in [0, 1, 2, 3]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C]:
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(SRC)})
                        m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x2A, 0x08, 0xCC, imm]))
                        self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 0, imm), (imm, hex(mask)))
                        self.assertEqual(m.xmm[17], model(SRC, OLD, mask, 0, imm) & ((1 << 128) - 1))
                        m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(SRC)})
                        m.step(dec(mod, [0x62, 0xE3, 0x7D, 0xAA, 0x08, 0xCC, imm]))
                        self.assertEqual(m.zmm[17], model(SRC, OLD, mask, 1, imm), (imm, hex(mask)))
                expect = {0: [0.0, 2.0, 2.0, -0.0, -2.0, 3.0, -4.0, 124.0],
                          1: [0.0, 1.0, 2.0, -1.0, -2.0, 3.0, -4.0, 123.0],
                          2: [1.0, 2.0, 3.0, -0.0, -1.0, 4.0, -3.0, 124.0],
                          3: [0.0, 1.0, 2.0, -0.0, -1.0, 3.0, -3.0, 123.0]}
                for imm, vals in expect.items():
                    m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 4: packd(SRC)})
                    m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x2A, 0x08, 0xCC, imm]))
                    self.assertEqual(m.zmm[17], packd([fbits(v) for v in vals]), imm)
                special = [0x7F800001, 0xFFC00002, fbits(float("inf")), fbits(float("-inf")),
                           fbits(-0.0), fbits(0.0), 1, 0x80000001]
                for imm in [0, 1, 2, 3]:
                    m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 4: packd(special)})
                    m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x2A, 0x08, 0xCC, imm]))
                    self.assertEqual(m.zmm[17], model(special, OLD, 0xFF, 0, imm), imm)
                    lanes = [(m.zmm[17] >> (32 * i)) & 0xFFFFFFFF for i in range(8)]
                    self.assertEqual(lanes[:6], [0x7FC00001, 0xFFC00002, fbits(float("inf")),
                        fbits(float("-inf")), fbits(-0.0), fbits(0.0)])
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 4: packd([fbits(1e30)] * 8)})
                m.step(dec(mod, [0x62, 0xE3, 0x7D, 0x2A, 0x08, 0xCC, 1]))
                self.assertEqual(m.zmm[17], packd([fbits(1e30)] * 8))
                m = machine(mod, k={2: 0xAA}, ymm={17: packd(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0x7D, 0x2A, 0x08, 0xC9, 2]))
                self.assertEqual(m.zmm[17], model(SRC, SRC, 0xAA, 0, 2))
                m = machine(mod, k={5: 0x81}, ymm={25: packd(OLD) | (0xFF << 256), 9: packd(SRC)})
                m.step(dec(mod, [0x62, 0x43, 0x7D, 0xAD, 0x08, 0xC9, 3]))
                self.assertEqual(m.zmm[25], model(SRC, OLD, 0x81, 1, 3))
if __name__ == "__main__": unittest.main()
