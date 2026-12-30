import struct, sys, unittest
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

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

SRC1 = [10.5, -3.25, 100.0, 0.5, -7.75, 3.0, 0.125, -42.5]
SRC2 = [1.5, 2.0, -20.0, 0.25, -0.75, 9.5, 0.625, -2.5]
OLD = [7.0, 8.0, 9.0, 11.0, -1.0, 13.25, 17.0, -19.5]

def packd(vals):
    return int.from_bytes(struct.pack("<8f", *vals), "little")

def model(mask, z, old=None, s1=None, s2=None):
    old = OLD if old is None else old
    s1 = SRC1 if s1 is None else s1
    s2 = SRC2 if s2 is None else s2
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(s1[i] - s2[i])
        elif z: out.append(0.0)
        else: out.append(old[i])
    return packd(out)

class MaskedEvex256RegDestAbove15Vsubps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x64, 0x2A, 0x5C, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x21, 0x64, 0xA7, 0x5C, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE1, 0x7C, 0x29, 0x5C, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE1, 0x64, 0xAA, 0x5C, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x81, 0x1C, 0x22, 0x5C, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x21, 0x04, 0x2B, 0x5C, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x41, 0x3C, 0xAD, 0x5C, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA1, 0x04, 0x26, 0x5C, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vsubps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x64, 0x2A, 0x5C, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE5), (1, 0xE9), (2, 0xE4), (2, 0x60), (2, 0x65), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x5D), (4, 0x58), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x99, 0x66, 0x33, 0xCC]:
                    m = machine(mod, k={2: mask}, xmm={17: packd(OLD), 3: packd(SRC1), 4: packd(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x64, 0x2A, 0x5C, 0xCC]))
                    self.assertEqual(m.xmm[17], model(mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: packd(OLD), 3: packd(SRC1), 4: packd(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x64, 0xAA, 0x5C, 0xCC]))
                    self.assertEqual(m.xmm[17], model(mask, 1), mask)
                old_int = (packd(OLD) & ~(0xFFFFFFFF << 32)) | (0x7FC00001 << 32)
                m = machine(mod, k={2: 0xFD}, xmm={17: old_int, 3: packd(SRC1), 4: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x64, 0x2A, 0x5C, 0xCC]))
                exp = (model(0xFD, 0) & ~(0xFFFFFFFF << 32)) | (0x7FC00001 << 32)
                self.assertEqual(m.xmm[17], exp)
                m = machine(mod, k={2: 0xAA}, xmm={17: packd(SRC1), 4: packd(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x74, 0x22, 0x5C, 0xCC]))
                self.assertEqual(m.xmm[17], model(0xAA, 0, old=SRC1))
                m = machine(mod, k={2: 0x55}, xmm={17: packd(SRC2), 3: packd(SRC1)})
                m.step(dec(mod, [0x62, 0xA1, 0x64, 0x2A, 0x5C, 0xC9]))
                self.assertEqual(m.xmm[17], model(0x55, 0, old=SRC2))
                m = machine(mod, k={5: 0x99}, xmm={25: (1 << 256) - 1, 8: packd(SRC1), 9: packd(SRC2)})
                m.step(dec(mod, [0x62, 0x41, 0x3C, 0xAD, 0x5C, 0xC9]))
                self.assertEqual(m.xmm[25], model(0x99, 1))
if __name__ == "__main__": unittest.main()
