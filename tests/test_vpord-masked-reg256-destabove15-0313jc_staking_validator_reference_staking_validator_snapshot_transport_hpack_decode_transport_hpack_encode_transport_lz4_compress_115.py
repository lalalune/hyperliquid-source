import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402
MODULES = [staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115, transport_hpack_encode_115, transport_lz4_compress_115]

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

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC1 = [0xFF00FF00, 0x0F0F0F0F, 0, 0xAAAAAAAA, 0x12345678, 0xFFFF0000, 0x00FF00FF, 0x80000000]
SRC2 = [0x00FF00FF, 0xF0F0F0F0, 0x9ABCDEF0, 0x55555555, 0x87654321, 0x0000FFFF, 0xFF00FF00, 0x7FFFFFFF]
OLD = [10, 20, 30, 40, 50, 60, 70, 80]

def model(s1, s2, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            out.append((s1[i] | s2[i]) & 0xFFFFFFFF)
        elif z:
            out.append(0)
        else:
            out.append(old[i])
    return pack(out)

class MaskedReg256DestAbove15Vpord(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x65, 0x2A, 0xEB, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x21, 0x65, 0xA7, 0xEB, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE1, 0x7D, 0x29, 0xEB, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE1, 0x65, 0xAA, 0xEB, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x81, 0x1D, 0x22, 0xEB, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x21, 0x05, 0x2B, 0xEB, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x41, 0x3D, 0xAD, 0xEB, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA1, 0x05, 0x26, 0xEB, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpord", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x65, 0x2A, 0xEB, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE9), (1, 0xE5), (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0xFE), (4, 0xEC), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x99, 0x66, 0x33, 0xCC]:
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 3: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0x2A, 0xEB, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), mask)
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), mask)
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 3: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x65, 0xAA, 0xEB, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), mask)
                # OR lanes: complementary patterns give all-ones, 0|src2 passes through
                m = machine(mod, k={2: 0xFF}, ymm={17: pack(OLD), 3: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x65, 0x2A, 0xEB, 0xCC]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFF, 0xFFFFFFFF)
                self.assertEqual((m.zmm[17] >> 32) & 0xFFFFFFFF, 0xFFFFFFFF)
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFFFFFF, 0x9ABCDEF0)
                self.assertEqual((m.zmm[17] >> 96) & 0xFFFFFFFF, 0xFFFFFFFF)
                # destination aliasing first source
                m = machine(mod, k={2: 0xAA}, ymm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x75, 0x22, 0xEB, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAA, 0))
                # destination aliasing second source
                m = machine(mod, k={2: 0x55}, ymm={17: pack(SRC2), 3: pack(SRC1)})
                m.step(dec(mod, [0x62, 0xA1, 0x65, 0x2A, 0xEB, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x55, 0))
                m = machine(mod, k={5: 0x99}, ymm={25: pack(OLD), 8: pack(SRC1), 9: pack(SRC2)})
                m.step(dec(mod, [0x62, 0x41, 0x3D, 0xAD, 0xEB, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x99, 1))
if __name__ == "__main__": unittest.main()
