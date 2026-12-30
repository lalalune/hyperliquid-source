import struct, sys, unittest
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

def bits(v):
    return struct.unpack("<I", struct.pack("<f", v))[0]

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

def packd(vals):
    return pack([bits(v) for v in vals])

SRC1 = [1.5, -2.0, 0.0, -0.0, 4.0, -1.0, 0.5, -0.5]
SRC2 = [2.5, -3.0, -0.0, 0.0, 3.0, 2.0, -0.5, 0.5]
OLD = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0]

def model(s1, s2, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1:
            a = struct.unpack("<f", struct.pack("<I", s1[i]))[0]
            b = struct.unpack("<f", struct.pack("<I", s2[i]))[0]
            out.append(s2[i] if a < b or a != a or b != b else s1[i])
        elif z:
            out.append(0)
        else:
            out.append(old[i])
    return pack(out)

class MaskedReg256DestAbove15Vmaxps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x64, 0x2A, 0x5F, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x21, 0x64, 0xA7, 0x5F, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE1, 0x7C, 0x29, 0x5F, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE1, 0x64, 0xAA, 0x5F, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x81, 0x1C, 0x22, 0x5F, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x21, 0x04, 0x2B, 0x5F, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x41, 0x3C, 0xAD, 0x5F, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA1, 0x04, 0x26, 0x5F, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vmaxps", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0x64, 0x2A, 0x5F, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE9), (1, 0xE5), (2, 0xE4), (2, 0x60), (2, 0x65), (2, 0x66), (2, 0x67), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        s1 = [bits(v) for v in SRC1]; s2 = [bits(v) for v in SRC2]
        old = [bits(v) for v in OLD]
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x99, 0x66, 0x33, 0xCC]:
                    m = machine(mod, k={2: mask}, ymm={17: pack(old) | (0xFF << 256), 3: pack(s1), 4: pack(s2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x64, 0x2A, 0x5F, 0xCC]))
                    self.assertEqual(m.zmm[17], model(s1, s2, old, mask, 0), mask)
                    self.assertEqual(m.xmm[17], model(s1, s2, old, mask, 0) & ((1 << 128) - 1), mask)
                    m = machine(mod, k={2: mask}, ymm={17: pack(old) | (0xFF << 256), 3: pack(s1), 4: pack(s2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x64, 0xAA, 0x5F, 0xCC]))
                    self.assertEqual(m.zmm[17], model(s1, s2, old, mask, 1), mask)
                # signed zeros keep first-source bits, NaN compare is
                # unordered so second source bits win either way
                nan1 = [0x7FC00001, bits(1.0), bits(-1.0), 0x7FA00000, bits(5.0), bits(-5.0), bits(0.0), 0xFFC00002]
                nan2 = [bits(2.0), 0x7FC00002, bits(0.5), bits(3.0), bits(4.0), bits(6.0), bits(-1.0), bits(1.0)]
                m = machine(mod, k={2: 0xFF}, ymm={17: pack(old), 3: pack(nan1), 4: pack(nan2)})
                m.step(dec(mod, [0x62, 0xE1, 0x64, 0x2A, 0x5F, 0xCC]))
                self.assertEqual(m.zmm[17], pack([bits(2.0), 0x7FC00002, bits(0.5), bits(3.0), bits(5.0), bits(6.0), bits(0.0), bits(1.0)]))
                self.assertEqual(m.zmm[17] >> 64 & 0xFFFFFFFF, bits(0.5))
                # destination aliasing first source
                m = machine(mod, k={2: 0xAA}, ymm={17: pack(s1), 4: pack(s2)})
                m.step(dec(mod, [0x62, 0xE1, 0x74, 0x22, 0x5F, 0xCC]))
                self.assertEqual(m.zmm[17], model(s1, s2, s1, 0xAA, 0))
                # destination aliasing second source
                m = machine(mod, k={2: 0x55}, ymm={17: pack(s2), 3: pack(s1)})
                m.step(dec(mod, [0x62, 0xA1, 0x64, 0x2A, 0x5F, 0xC9]))
                self.assertEqual(m.zmm[17], model(s1, s2, s2, 0x55, 0))
                m = machine(mod, k={5: 0x99}, ymm={25: pack(old), 8: pack(s1), 9: pack(s2)})
                m.step(dec(mod, [0x62, 0x41, 0x3C, 0xAD, 0x5F, 0xC9]))
                self.assertEqual(m.zmm[25], model(s1, s2, old, 0x99, 1))
if __name__ == "__main__": unittest.main()
