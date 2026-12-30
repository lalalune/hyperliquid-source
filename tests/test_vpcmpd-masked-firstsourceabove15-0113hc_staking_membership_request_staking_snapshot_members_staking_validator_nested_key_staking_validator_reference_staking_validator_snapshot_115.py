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
def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack(vals):
    r = 0
    for i, v in enumerate(vals): r |= (v & 0xFFFFFFFF) << (32 * i)
    return r
class MaskedFirstSourceAbove15Vpcmpd(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF3, 0x75, 0x02, 0x1F, 0xDA, 0x01], 3, 17, 1 | 2 << 8 | 2 << 11),
                    ([0x62, 0x93, 0x05, 0x07, 0x1F, 0xFF, 0x07], 7, 31, 7 | 7 << 8 | 31 << 11),
                    ([0x62, 0xF3, 0x7D, 0x01, 0x1F, 0xC8, 0x00], 1, 16, 0 | 1 << 8 | 0 << 11),
                    ([0x62, 0xD3, 0x3D, 0x03, 0x1F, 0xD1, 0x05], 2, 24, 5 | 3 << 8 | 9 << 11),
                    ([0x62, 0xB3, 0x5D, 0x04, 0x1F, 0xEA, 0x02], 5, 20, 2 | 4 << 8 | 18 << 11),
                    ([0x62, 0x93, 0x6D, 0x06, 0x1F, 0xF1, 0x03], 6, 18, 3 | 6 << 8 | 25 << 11),
                ]
                for raw, a, b, cc in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpcmpd", ("k", a), ("x", b), 16, cc, 7))
                base = [0x62, 0xF3, 0x75, 0x02, 0x1F, 0xDA, 0x01]
                bad = []
                for idx, val in [(1, 0x73), (1, 0xE3), (1, 0xF2), (1, 0xF7), (1, 0xF0), (2, 0xF5), (2, 0x74), (2, 0x76), (2, 0x71), (3, 0x82), (3, 0x22), (3, 0x42), (3, 0x12), (3, 0x0A), (3, 0x00), (4, 0x1E), (5, 0x9A), (5, 0x5A), (5, 0x1A)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                pairs = [([0, -1, 5, -2147483648], [0, 1, 5, 2147483647]), ([7, -7, 100, -100], [7, -8, 99, -100])]
                for va, vb in pairs:
                    for pred in range(8):
                        for mask in [0, 1, 5, 10, 15, 0xFF]:
                            m = machine(mod, k={3: 0xFFFF, 2: mask}, xmm={17: pack(va), 2: pack(vb)})
                            m.step(dec(mod, [0x62, 0xF3, 0x75, 0x02, 0x1F, 0xDA, pred]))
                            exp = 0
                            for i in range(4):
                                a, b = va[i], vb[i]
                                hit = (a == b, a < b, a <= b, False, a != b, a >= b, a > b, True)[pred]
                                if hit: exp |= 1 << i
                            self.assertEqual(m.k[3], exp & mask & 15, (va, vb, pred, mask))
                m = machine(mod, k={7: 15}, xmm={31: pack([1, 2, 3, 4])})
                m.step(dec(mod, [0x62, 0x93, 0x05, 0x07, 0x1F, 0xFF, 0]))
                self.assertEqual(m.k[7], 15)
                m = machine(mod, k={1: 0}, xmm={16: pack([9, 9, 9, 9]), 0: pack([9, 9, 9, 9])})
                m.step(dec(mod, [0x62, 0xF3, 0x7D, 0x01, 0x1F, 0xC8, 7]))
                self.assertEqual(m.k[1], 0)
if __name__ == "__main__": unittest.main()
