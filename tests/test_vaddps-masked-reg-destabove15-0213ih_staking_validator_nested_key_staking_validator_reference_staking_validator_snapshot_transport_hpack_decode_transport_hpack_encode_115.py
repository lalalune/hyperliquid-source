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

def packf(vals):
    out = 0
    for i, v in enumerate(vals):
        out |= struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
    return out

SRC1 = [1.5, -2.25, 3.0, 0.125, -0.5, 16.0, 0.0078125, -123.5]
SRC2 = [0.5, 2.25, -1.5, 7.875, 0.25, -16.5, 0.0078125, 23.5]
OLD = [10.0, 20.0, -5.5, 100.0, 1.0, -2.0, 3.5, -4.5]

def model(s1, s2, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(struct.unpack("<f", struct.pack("<f", s1[i] + s2[i]))[0])
        elif z: out.append(0.0)
        else: out.append(old[i])
    return packf(out)

class MaskedRegDestAbove15Vaddps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x64, 0x2A, 0x58, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x21, 0x64, 0xA7, 0x58, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE1, 0x7C, 0x29, 0x58, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE1, 0x64, 0xAA, 0x58, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x81, 0x1C, 0x22, 0x58, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x21, 0x04, 0x2B, 0x58, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x41, 0x3C, 0xAD, 0x58, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA1, 0x04, 0x26, 0x58, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vaddps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x64, 0x2A, 0x58, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE9), (2, 0x65), (2, 0xE4), (2, 0x66), (2, 0x60), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0x57), (4, 0x59), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x99, 0x66, 0x3C, 0xC3]:
                    m = machine(mod, k={2: mask}, xmm={17: packf(OLD), 3: packf(SRC1), 4: packf(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x64, 0x2A, 0x58, 0xCC]))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: packf(OLD), 3: packf(SRC1), 4: packf(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x64, 0xAA, 0x58, 0xCC]))
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 1), mask)
                m = machine(mod, k={2: 0xAA}, xmm={17: packf(SRC1), 4: packf(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0x74, 0x22, 0x58, 0xCC]))
                self.assertEqual(m.xmm[17], model(SRC1, SRC2, SRC1, 0xAA, 0))
                m = machine(mod, k={2: 0x55}, xmm={17: packf(SRC2), 3: packf(SRC1)})
                m.step(dec(mod, [0x62, 0xA1, 0x64, 0x2A, 0x58, 0xC9]))
                self.assertEqual(m.xmm[17], model(SRC1, SRC2, SRC2, 0x55, 0))
                m = machine(mod, k={5: 0x99}, xmm={25: packf(OLD), 8: packf(SRC1), 9: packf(SRC2)})
                m.step(dec(mod, [0x62, 0x41, 0x3C, 0xAD, 0x58, 0xC9]))
                self.assertEqual(m.xmm[25], model(SRC1, SRC2, OLD, 0x99, 1))
if __name__ == "__main__": unittest.main()
