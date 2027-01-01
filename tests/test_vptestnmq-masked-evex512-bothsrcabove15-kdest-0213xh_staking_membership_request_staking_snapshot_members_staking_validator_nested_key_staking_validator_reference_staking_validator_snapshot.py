import sys, unittest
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
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC1 = [0, 1, 2, 255, 9223372036854775808, 18446744073709551615, 12297829382473034410, 4660]
SRC2 = [5, 0, 2, 15, 9223372036854775808, 0, 6148914691236517205, 4294901760]
def model(s1, s2, old, mask):
    out = 0
    for lane in range(8):
        if mask >> lane & 1:
            bit = 1 if s1[lane] & s2[lane] == 0 else 0
        else:
            bit = old >> lane & 1
        out |= bit << lane
    return out
class MaskedReg512BothSrcAbove15KDest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 246, 67, 39, 210], 2, ('x', 18), 275, 6), ([98, 146, 134, 65, 39, 255], 7, ('x', 31), 497, 6), ([98, 178, 254, 71, 39, 200], 1, ('x', 16), 263, 6), ([98, 178, 150, 66, 39, 228], 4, ('x', 20), 466, 6), ([98, 146, 222, 70, 39, 237], 5, ('x', 29), 326, 6), ([98, 178, 158, 68, 39, 243], 6, ('x', 19), 452, 6), ([98, 178, 142, 69, 39, 221], 3, ('x', 21), 485, 6), ([98, 178, 230, 71, 39, 214], 2, ('x', 22), 311, 6), ([98, 178, 246, 65, 39, 201], 1, ('x', 17), 273, 6), ([98, 146, 190, 67, 39, 232], 5, ('x', 24), 387, 6), ([98, 178, 134, 66, 39, 248], 7, ('x', 16), 498, 6), ([98, 146, 254, 68, 39, 231], 4, ('x', 31), 260, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestnmq", ("k", a), b, 8, cc, size))
                base = [98, 178, 246, 67, 39, 210]
                bad = []
                for idx, val in [(1, 242), (1, 50), (1, 162), (1, 177), (1, 179), (2, 118), (2, 245), (2, 247), (2, 244), (2, 242), (3, 195), (3, 35), (3, 3), (3, 99), (3, 83), (3, 75), (3, 64), (4, 38), (4, 40), (4, 0), (5, 194), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    for old in [0, 255, 0xA5, 0x5A]:
                        m = machine(mod, k={2: old | 0xFF00, 3: mask}, zmm={17: pack(SRC1), 18: pack(SRC2)})
                        m.step(dec(mod, [98, 178, 246, 67, 39, 210]))
                        self.assertEqual(m.k[2], model(SRC1, SRC2, old, mask), (hex(mask), hex(old)))
                m = machine(mod, k={7: 0xA5, 1: 255}, zmm={31: pack(SRC1)})
                m.step(dec(mod, [98, 146, 134, 65, 39, 255]))
                self.assertEqual(m.k[7], model(SRC1, SRC1, 0xA5, 255))
                m = machine(mod, k={1: 0xA5, 7: 0x55}, zmm={16: pack(SRC1)})
                m.step(dec(mod, [98, 178, 254, 71, 39, 200]))
                self.assertEqual(m.k[1], model(SRC1, SRC1, 0xA5, 0x55))
                m = machine(mod, k={4: 0x3C, 2: 0xAA}, zmm={29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 178, 150, 66, 39, 228]))
                self.assertEqual(m.k[4], model(SRC1, SRC2, 0x3C, 0xAA))
                m = machine(mod, k={5: 0xC3, 6: 0xF0}, zmm={20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 146, 222, 70, 39, 237]))
                self.assertEqual(m.k[5], model(SRC1, SRC2, 0xC3, 0xF0))
                m = machine(mod, k={1: 0xAA}, zmm={17: pack(SRC1)})
                m.step(dec(mod, [98, 178, 246, 65, 39, 201]))
                self.assertEqual(m.k[1], model(SRC1, SRC1, 0xAA, 0xAA))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0, 3: 255}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 246, 67, 39, 210]))
            self.assertEqual(m.k[2], 0xE3)
            m = machine(mod, k={2: 0xA5, 3: 0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 246, 67, 39, 210])); self.assertEqual(m.k[2], 0xA5)
            m = machine(mod, k={2: 0xFFA5, 3: 0}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 246, 67, 39, 210])); self.assertEqual(m.k[2], 0xA5)
            m = machine(mod, k={2: 0, 3: 128}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 246, 67, 39, 210])); self.assertEqual(m.k[2], 128)
            m = machine(mod, k={2: 255, 3: 4}, zmm={17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 246, 67, 39, 210])); self.assertEqual(m.k[2], 251)
if __name__ == "__main__": unittest.main()
