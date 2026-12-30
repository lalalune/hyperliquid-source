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

def machine(mod, k=None, xmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (xmm or {}).items(): m.xmm[i] = v
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

def model(a_vals, b_vals, mask):
    result = 0
    for i, (a, b) in enumerate(zip(a_vals, b_vals)):
        if (~a & 0xFFFFFFFF) & b != 0:
            result |= 1 << i
    return result & mask & 0xFF

class MaskedRegFirstSrcAbove15Vptestnmd256(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xF2, 0x7E, 0x21, 0x27, 0xC0], 0, ("x", 0), 16 | 1 << 5, 6),
                    ([0x62, 0x92, 0x06, 0x27, 0x27, 0xFF], 7, ("x", 31), 31 | 7 << 5, 6),
                    ([0x62, 0xF2, 0x76, 0x22, 0x27, 0xCC], 1, ("x", 4), 17 | 2 << 5, 6),
                    ([0x62, 0xB2, 0x5E, 0x25, 0x27, 0xD9], 3, ("x", 17), 20 | 5 << 5, 6),
                    ([0x62, 0x92, 0x7E, 0x22, 0x27, 0xCF], 1, ("x", 31), 16 | 2 << 5, 6),
                    ([0x62, 0xD2, 0x3E, 0x23, 0x27, 0xF1], 6, ("x", 9), 24 | 3 << 5, 6),
                    ([0x62, 0xB2, 0x06, 0x26, 0x27, 0xE0], 4, ("x", 16), 31 | 6 << 5, 6),
                    ([0x62, 0xF2, 0x6E, 0x24, 0x27, 0xEA], 5, ("x", 2), 18 | 4 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vptestnmd", ("k", a), b, 32, cc, size))
                base = [0x62, 0xF2, 0x76, 0x22, 0x27, 0xCC]
                bad = []
                for idx, val in [(1, 0x72), (1, 0xE2), (1, 0xFA), (1, 0xF1), (1, 0xF3), (1, 0xF0),
                                 (2, 0xF6), (2, 0x72), (2, 0x75), (2, 0x74), (2, 0x77),
                                 (3, 0xA2), (3, 0x02), (3, 0x42), (3, 0x62), (3, 0x32), (3, 0x2A), (3, 0x20),
                                 (4, 0x26), (4, 0x28), (4, 0x25),
                                 (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                a_vals = [0xAAAAAAAA, 0xF0F0F0F0, 0, 0x12345678, 0xFFFFFFFF, 0x0F0F0F0F, 0x80000000, 0x7FFFFFFF]
                b_vals = [0x55555555, 0x0F0F0F0F, 0xFFFFFFFF, 0x12345678, 0xFFFFFFFF, 0xF0F0F0F0, 0x7FFFFFFF, 0x80000000]
                for mask in [0, 1, 2, 0xA5, 0x5A, 0xFF, 0x1FF]:
                    m = machine(mod, k={1: 0xFFFF, 2: mask},
                                xmm={17: pack(a_vals), 4: pack(b_vals)})
                    m.step(dec(mod, [0x62, 0xF2, 0x76, 0x22, 0x27, 0xCC]))
                    self.assertEqual(m.k[1], model(a_vals, b_vals, mask), mask)
                a2 = [0] * 8
                b2 = [0xFFFFFFFF] * 8
                for preset in [0, 1, 0x3C, 0xA5, 0xFF, 0x1A5]:
                    m = machine(mod, k={1: preset},
                                xmm={17: pack(a2), 0: pack(b2)})
                    m.step(dec(mod, [0x62, 0xF2, 0x76, 0x21, 0x27, 0xC8]))
                    self.assertEqual(m.k[1], model(a2, b2, preset), preset)
                m = machine(mod, k={2: 0xFF}, xmm={31: pack(a_vals), 4: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xF2, 0x06, 0x22, 0x27, 0xCC]))
                self.assertEqual(m.k[1], model(a_vals, b_vals, 0xFF))
                m = machine(mod, k={2: 0xA5}, xmm={16: pack(a_vals), 4: pack(b_vals)})
                m.step(dec(mod, [0x62, 0xF2, 0x7E, 0x22, 0x27, 0xCC]))
                self.assertEqual(m.k[1], model(a_vals, b_vals, 0xA5))
if __name__ == "__main__":
    unittest.main()
