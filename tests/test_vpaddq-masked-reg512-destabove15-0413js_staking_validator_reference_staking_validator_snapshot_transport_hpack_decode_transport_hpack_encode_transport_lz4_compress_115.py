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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out

SRC1 = [1, 0xFFFFFFFFFFFFFFFF, 0x123456789ABCDEF0, 0x8000000000000000, 0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFE, 0x0001000000000000, 0xDEADBEEFCAFEBABE]
SRC2 = [2, 1, 0x1111111111111111, 0xFFFFFFFFFFFFFFFF, 1, 2, 0xFFFF000000000000, 0x0101010101010101]
OLD = [10, 20, 30, 40, 50, 60, 70, 80]

def model(s1, s2, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            out.append((s1[i] + s2[i]) & 0xFFFFFFFFFFFFFFFF)
        elif z:
            out.append(0)
        else:
            out.append(old[i])
    return pack(out)

class MaskedReg512DestAbove15Vpaddq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0xE5, 0x4A, 0xD4, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x21, 0xE5, 0xC7, 0xD4, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE1, 0xFD, 0x49, 0xD4, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE1, 0xE5, 0xCA, 0xD4, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x81, 0x9D, 0x42, 0xD4, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x21, 0x85, 0x4B, 0xD4, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x41, 0xBD, 0xCD, 0xD4, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA1, 0x85, 0x46, 0xD4, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpaddq", ("x", a), b, 64, cc, size))
                base = [0x62, 0xE1, 0xE5, 0x4A, 0xD4, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE9), (1, 0xE5), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x2A), (3, 0x6A), (3, 0x5A), (3, 0x48), (4, 0xFE), (4, 0xD5), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x99, 0x66, 0x3C, 0xC3, 0xB5]:
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 512), 3: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x4A, 0xD4, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), mask)
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), mask)
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 512), 3: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0xE5, 0xCA, 0xD4, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), mask)
                # add lanes: 1+2, all-ones+1 wraps, sign-bit+all-ones
                m = machine(mod, k={2: 0xFF}, ymm={17: pack(OLD), 3: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x4A, 0xD4, 0xCC]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFFFFFFFFFF, 3)
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFFFFFFFFFFFFFF, 0)
                self.assertEqual((m.zmm[17] >> 128) & 0xFFFFFFFFFFFFFFFF, 0x23456789ABCDF001)
                self.assertEqual((m.zmm[17] >> 192) & 0xFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF)
                self.assertEqual((m.zmm[17] >> 448) & 0xFFFFFFFFFFFFFFFF, 0xDFAEBFF0CBFFBBBF)
                # destination aliasing first source
                m = machine(mod, k={2: 0xAA}, ymm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0xF5, 0x42, 0xD4, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAA, 0))
                # destination aliasing second source
                m = machine(mod, k={2: 0x55}, ymm={17: pack(SRC2), 3: pack(SRC1)})
                m.step(dec(mod, [0x62, 0xA1, 0xE5, 0x4A, 0xD4, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x55, 0))
                m = machine(mod, k={5: 0x99}, ymm={25: pack(OLD), 8: pack(SRC1), 9: pack(SRC2)})
                m.step(dec(mod, [0x62, 0x41, 0xBD, 0xCD, 0xD4, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x99, 1))
if __name__ == "__main__": unittest.main()
