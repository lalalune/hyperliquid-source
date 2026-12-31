import struct, sys, unittest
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

def fbits(x): return struct.unpack("<I", struct.pack("<f", x))[0]
def packf(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
def packh(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

SRC = [fbits(1.0), fbits(-2.0), fbits(1.5), fbits(0.5),
       fbits(65504.0), fbits(0.1), 0x7F800000, 0x80000000]
HALF = [0x3C00, 0xC000, 0x3E00, 0x3800, 0x7BFF,
        struct.unpack("<H", struct.pack("<e", struct.unpack("<f", struct.pack("<I", fbits(0.1)))[0]))[0],
        0x7C00, 0x8000]
OLD = [0xA000 + i for i in range(8)]
def model(half, old, mask, z):
    return packh([half[i] if mask >> i & 1 else (0 if z else old[i]) for i in range(8)])

class MaskedReg256DestAbove15Vcvtps2ph(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xB3, 0x7D, 0x2A, 0x1D, 0xE1, 0x05], 17, ("x", 4), 2 | 5 << 4, 7), ([0x62, 0xB3, 0x7D, 0xAA, 0x1D, 0xE1, 0x00], 17, ("x", 4), 2 | 1 << 3, 7), ([0x62, 0x83, 0x7D, 0xAF, 0x1D, 0xE7, 0x03], 31, ("x", 20), 7 | 1 << 3 | 3 << 4, 7), ([0x62, 0xB3, 0x7D, 0x29, 0x1D, 0xC0, 0x00], 16, ("x", 0), 1, 7), ([0x62, 0xA3, 0x7D, 0x2A, 0x1D, 0xD1, 0x01], 17, ("x", 18), 2 | 1 << 4, 7), ([0x62, 0x83, 0x7D, 0x2B, 0x1D, 0xC0, 0x02], 24, ("x", 16), 3 | 2 << 4, 7), ([0x62, 0x13, 0x7D, 0xAD, 0x1D, 0xC9, 0x04], 25, ("x", 9), 5 | 1 << 3 | 4 << 4, 7), ([0x62, 0x23, 0x7D, 0x2E, 0x1D, 0xFC, 0x07], 20, ("x", 31), 6 | 7 << 4, 7), ([0x62, 0xA3, 0x7D, 0x2A, 0x1D, 0xC9, 0x00], 17, ("x", 17), 2, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vcvtps2ph", ("x", a), b, 32, cc, size))
                base = [0x62, 0xB3, 0x7D, 0x2A, 0x1D, 0xE1, 0x05]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xB2), (1, 0xB1), (1, 0xB0), (1, 0xBF), (1, 0xB7), (2, 0x7C), (2, 0x7E), (2, 0x7F), (2, 0xFD), (2, 0x75), (2, 0x79), (3, 0x0A), (3, 0x6A), (3, 0x3A), (3, 0x22), (3, 0x28), (4, 0x1C), (4, 0x1E), (4, 0x00), (4, 0xFF), (5, 0x61), (5, 0x21), (5, 0xA1)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C, 0x0F, 0xF0]:
                    m = machine(mod, k={2: mask}, ymm={17: packh(OLD) | (0xFF << 256), 4: packf(SRC)})
                    m.step(dec(mod, [0x62, 0xB3, 0x7D, 0xAA, 0x1D, 0xE1, 0x00]))
                    self.assertEqual(m.zmm[17], model(HALF, OLD, mask, 1), hex(mask))
                    self.assertEqual(m.xmm[17], model(HALF, OLD, mask, 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packh(OLD) | (0xFF << 256), 4: packf(SRC)})
                    m.step(dec(mod, [0x62, 0xB3, 0x7D, 0x2A, 0x1D, 0xE1, 0x04]))
                    self.assertEqual(m.zmm[17], model(HALF, OLD, mask, 0), hex(mask))
                # rounding modes: imm0 RN, imm3 trunc, imm1 floor, imm2 ceil
                src = [fbits(65520.0), fbits(-65520.0), fbits(1.00048828125), fbits(-1.00048828125),
                       fbits(2 ** -25), fbits(-(2 ** -25)), 0x7FA00000, 0xFF800001]
                expect = {0: [0x7C00, 0xFC00, 0x3C00, 0xBC00, 0x0000, 0x8000, 0x7F00, 0xFE00],
                          3: [0x7BFF, 0xFBFF, 0x3C00, 0xBC00, 0x0000, 0x8000, 0x7F00, 0xFE00],
                          1: [0x7BFF, 0xFC00, 0x3C00, 0xBC01, 0x0000, 0x8001, 0x7F00, 0xFE00],
                          2: [0x7C00, 0xFBFF, 0x3C01, 0xBC00, 0x0001, 0x8000, 0x7F00, 0xFE00]}
                for imm, half in expect.items():
                    m = machine(mod, k={2: 0xFF}, ymm={17: packh(OLD), 4: packf(src)})
                    m.step(dec(mod, [0x62, 0xB3, 0x7D, 0x2A, 0x1D, 0xE1, imm]))
                    self.assertEqual(m.zmm[17], packh(half), imm)
                # subnormal half and tie-to-even at min normal boundary
                src = [fbits(2 ** -24), fbits(3 * 2 ** -25), fbits(2 ** -14), fbits(-(2 ** -24)),
                       fbits(70000.0), fbits(-70000.0), 0x00000001, 0x807FFFFF]
                m = machine(mod, k={2: 0xFF}, ymm={17: packh(OLD), 4: packf(src)})
                m.step(dec(mod, [0x62, 0xB3, 0x7D, 0x2A, 0x1D, 0xE1, 0x00]))
                self.assertEqual(m.zmm[17], packh([0x0001, 0x0002, 0x0400, 0x8001, 0x7C00, 0xFC00, 0x0000, 0x8000]))
                m = machine(mod, k={2: 0xFF}, ymm={17: packh(OLD), 4: packf(src)})
                m.step(dec(mod, [0x62, 0xB3, 0x7D, 0x2A, 0x1D, 0xE1, 0x03]))
                self.assertEqual(m.zmm[17], packh([0x0001, 0x0001, 0x0400, 0x8001, 0x7BFF, 0xFBFF, 0x0000, 0x8000]))
                # destination aliasing source: read before write
                m = machine(mod, k={2: 0xAA}, ymm={17: packf(SRC)})
                m.step(dec(mod, [0x62, 0xA3, 0x7D, 0x2A, 0x1D, 0xC9, 0x00]))
                oldh = [(packf(SRC) >> (16 * i)) & 0xFFFF for i in range(8)]
                self.assertEqual(m.zmm[17], model(HALF, oldh, 0xAA, 0))
                m = machine(mod, k={5: 0x81}, ymm={25: packh(OLD), 9: packf(SRC)})
                m.step(dec(mod, [0x62, 0x13, 0x7D, 0xAD, 0x1D, 0xC9, 0x04]))
                self.assertEqual(m.zmm[25], model(HALF, OLD, 0x81, 1))
if __name__ == "__main__": unittest.main()
