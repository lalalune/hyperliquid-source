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

def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out

A = [0xFF, 0x0F, 0x00, 0x80, 0x01, 0xF0, 0x55, 0xAA, 0x12, 0x34, 0x00, 0x7F, 0xC0, 0x03, 0x99, 0x5A]
B = [0x01, 0xF0, 0xFF, 0x80, 0x02, 0x0F, 0x55, 0x55, 0x00, 0x34, 0x00, 0x80, 0x3F, 0x03, 0x66, 0xA5]
OLD = 0xBEEF

def model(a, b, old, mask):
    out = 0
    for i in range(16):
        if mask >> i & 1: bit = 1 if a[i] & b[i] else 0
        else: bit = old >> i & 1
        out |= bit << i
    return out

class MaskedRegFirstSrcAbove15Vptestmb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xB2, 0x65, 0x02, 0x26, 0xCC], 1, ("x", 20), 19 | 2 << 5, 6),
                    ([0x62, 0x92, 0x05, 0x07, 0x26, 0xFF], 7, ("x", 31), 31 | 7 << 5, 6),
                    ([0x62, 0xF2, 0x7D, 0x01, 0x26, 0xC0], 0, ("x", 0), 16 | 1 << 5, 6),
                    ([0x62, 0xD2, 0x3D, 0x05, 0x26, 0xD9], 3, ("x", 9), 24 | 5 << 5, 6),
                    ([0x62, 0xB2, 0x75, 0x03, 0x26, 0xD0], 2, ("x", 16), 17 | 3 << 5, 6),
                    ([0x62, 0xB2, 0x1D, 0x06, 0x26, 0xE1], 4, ("x", 17), 28 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vptestmb", ("k", a), b, 16, cc, size))
                base = [0x62, 0xB2, 0x65, 0x02, 0x26, 0xCC]
                bad = []
                for idx, val in [(1, 0x32), (1, 0xA2), (1, 0xB1), (1, 0xB3), (1, 0xB6),
                                 (2, 0xE5), (2, 0x61), (2, 0x64), (2, 0x66),
                                 (3, 0x82), (3, 0x22), (3, 0x42), (3, 0x12), (3, 0x0A), (3, 0x00),
                                 (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 1, 0x5555, 0xAAAA, 0xFFFF, 0x1234, 0x8001]:
                    m = machine(mod, k={1: OLD | 0x10000, 2: mask}, xmm={19: packb(A), 20: packb(B)})
                    m.step(dec(mod, [0x62, 0xB2, 0x65, 0x02, 0x26, 0xCC]))
                    self.assertEqual(m.k[1], model(A, B, OLD, mask), mask)
                m = machine(mod, k={2: 0x0F0F}, xmm={19: packb(A), 20: packb(B)})
                m.step(dec(mod, [0x62, 0xB2, 0x65, 0x02, 0x26, 0xD4]))
                self.assertEqual(m.k[2], model(A, B, 0x0F0F, 0x0F0F))
                m = machine(mod, k={0: OLD, 1: 0xFFFF}, xmm={16: packb(B), 0: packb(A)})
                m.step(dec(mod, [0x62, 0xF2, 0x7D, 0x01, 0x26, 0xC0]))
                self.assertEqual(m.k[0], model(B, A, OLD, 0xFFFF))
                m = machine(mod, k={7: OLD}, xmm={31: packb(A)})
                m.step(dec(mod, [0x62, 0x92, 0x05, 0x07, 0x26, 0xFF]))
                self.assertEqual(m.k[7], model(A, A, OLD, OLD))
if __name__ == "__main__": unittest.main()
