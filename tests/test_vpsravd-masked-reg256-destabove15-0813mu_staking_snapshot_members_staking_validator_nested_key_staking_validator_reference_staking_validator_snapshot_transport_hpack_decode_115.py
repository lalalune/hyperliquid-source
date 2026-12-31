import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402
MODULES = [staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115]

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

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

SRC1 = [-2147483648, -1, 2147483647, -1000000, 1000000, -16, 16, -123456789]
SRC2 = [0, 31, 1, 5, 32, 33, 63, 0xFFFFFFFF]
OLD = [0x40000000 + i for i in range(8)]
def model(src1, src2, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            out.append(src1[i] >> ((src2[i] & 0xFFFFFFFF) & 31))
        elif z: out.append(0)
        else: out.append(old[i])
    return packd(out)

class MaskedReg256DestAbove15Vpsravd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0x5D, 0x2A, 0x46, 0xCD], 17, ("x", 5), 4 | 2 << 5, 6), ([0x62, 0x22, 0x5D, 0xA7, 0x46, 0xFD], 31, ("x", 21), 20 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE2, 0x7D, 0x29, 0x46, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE2, 0x5D, 0xAA, 0x46, 0xCD], 17, ("x", 5), 4 | 2 << 5 | 1 << 8, 6), ([0x62, 0x82, 0x5D, 0x2A, 0x46, 0xCF], 17, ("x", 31), 4 | 2 << 5, 6), ([0x62, 0x22, 0x7D, 0x23, 0x46, 0xC1], 24, ("x", 17), 16 | 3 << 5, 6), ([0x62, 0x42, 0x35, 0xAD, 0x46, 0xCA], 25, ("x", 10), 9 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA2, 0x75, 0x26, 0x46, 0xE2], 20, ("x", 18), 17 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpsravd", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0x5D, 0x2A, 0x46, 0xCD]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0xDD), (2, 0x59), (2, 0x5C), (2, 0x5E), (2, 0x5F), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x47), (4, 0x45), (4, 0xFF), (4, 0x00), (5, 0x4D), (5, 0x0D), (5, 0x8D)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C, 0xC3]:
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(SRC1), 5: packd(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0x5D, 0x2A, 0x46, 0xCD]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packd(OLD) | (0xFF << 256), 4: packd(SRC1), 5: packd(SRC2)})
                    m.step(dec(mod, [0x62, 0xE2, 0x5D, 0xAA, 0x46, 0xCD]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xFF}, ymm={17: packd(OLD), 4: packd(SRC1), 5: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0x5D, 0x2A, 0x46, 0xCD]))
                # count masked to low 5 bits; sign replicated
                self.assertEqual(m.zmm[17] & 0xFFFFFFFF, 0x80000000)
                self.assertEqual((m.zmm[17] >> 32) & 0xFFFFFFFF, 0xFFFFFFFF)
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFFFFFF, 1073741823)
                self.assertEqual((m.zmm[17] >> 128) & 0xFFFFFFFF, 1000000)
                self.assertEqual((m.zmm[17] >> 160) & 0xFFFFFFFF, (-8) & 0xFFFFFFFF)
                self.assertEqual((m.zmm[17] >> 224) & 0xFFFFFFFF, (-1) & 0xFFFFFFFF)
                # destination aliasing src1 value: read before write
                m = machine(mod, k={2: 0xAA}, ymm={17: packd(SRC1), 5: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE2, 0x75, 0x22, 0x46, 0xCD]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xAA, 0))
                # destination aliasing src2 count
                m = machine(mod, k={2: 0x55}, ymm={17: packd(SRC2), 4: packd(SRC1)})
                m.step(dec(mod, [0x62, 0xA2, 0x5D, 0x2A, 0x46, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x55, 0))
                m = machine(mod, k={5: 0x81}, ymm={25: packd(OLD), 9: packd(SRC1), 10: packd(SRC2)})
                m.step(dec(mod, [0x62, 0x42, 0x35, 0xAD, 0x46, 0xCA]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x81, 1))
if __name__ == "__main__": unittest.main()
