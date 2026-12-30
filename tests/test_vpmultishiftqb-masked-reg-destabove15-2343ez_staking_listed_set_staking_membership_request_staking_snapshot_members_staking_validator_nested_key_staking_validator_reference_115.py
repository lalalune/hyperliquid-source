import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
MODULES = [staking_listed_set115, staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115]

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

SRC = int.from_bytes(bytes([0, 8, 16, 24, 32, 40, 48, 56, 1, 9, 17, 25, 33, 41, 49, 57]), "little")
OTHER = 0x18171615141312110807060504030201
EXPECT = 0x8C0B8B0A8A0989080807060504030201
SRC2 = int.from_bytes(bytes([64, 65, 127, 128, 255, 63, 62, 61] + [0] * 8), "little")
EXPECT2 = 0x11111111111111110804020201020001
OLD = 0xA0A1A2A3A4A5A6A7A8A9AAABACADAEAF

def model(control, data, old, mask, z):
    out = 0
    for i in range(2):
        qword = (data >> (64 * i)) & 0xFFFFFFFFFFFFFFFF
        for j in range(8):
            at = 8 * i + j
            if mask >> at & 1:
                shift = (control >> (8 * at)) & 0x3F
                rotated = ((qword >> shift) | ((qword << (64 - shift)) & 0xFFFFFFFFFFFFFFFF)) if shift else qword
                lane = rotated & 0xFF
            elif z: lane = 0
            else: lane = (old >> (8 * at)) & 0xFF
            out |= lane << (8 * at)
    return out

class MaskedRegDestAbove15Vpmultishiftqb(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [
                    ([0x62, 0xE2, 0xE5, 0x0A, 0x83, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6),
                    ([0x62, 0x22, 0xE5, 0x87, 0x83, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6),
                    ([0x62, 0xE2, 0xFD, 0x09, 0x83, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6),
                    ([0x62, 0xE2, 0xE5, 0x8A, 0x83, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6),
                    ([0x62, 0x82, 0x9D, 0x02, 0x83, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6),
                    ([0x62, 0x22, 0x85, 0x0B, 0x83, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6),
                    ([0x62, 0x42, 0xBD, 0x8D, 0x83, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6),
                    ([0x62, 0xA2, 0x85, 0x06, 0x83, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6),
                ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpmultishiftqb", ("x", a), b, 16, cc, size))
                base = [0x62, 0xE2, 0xE5, 0x0A, 0x83, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xEA),
                                 (2, 0x65), (2, 0xE4), (2, 0xE6), (2, 0xE7), (2, 0xE1),
                                 (3, 0x2A), (3, 0x4A), (3, 0x6A), (3, 0x1A), (3, 0x08), (3, 0x88),
                                 (4, 0x82), (4, 0x84), (4, 0xFF),
                                 (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in (0, 0xFFFF, 0xAAAA, 0x5555, 0x00FF, 0x8001):
                    m = machine(mod, k={2: mask}, xmm={17: OLD, 3: SRC, 4: OTHER})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x0A, 0x83, 0xCC]))
                    self.assertEqual(m.xmm[17], model(SRC, OTHER, OLD, mask, 0), mask)
                    m = machine(mod, k={2: mask}, xmm={17: OLD, 3: SRC, 4: OTHER})
                    m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x8A, 0x83, 0xCC]))
                    self.assertEqual(m.xmm[17], model(SRC, OTHER, OLD, mask, 1), mask)
                m = machine(mod, k={2: 0xFFFF}, xmm={17: OLD, 3: SRC, 4: OTHER})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x0A, 0x83, 0xCC]))
                self.assertEqual(m.xmm[17], EXPECT)
                m = machine(mod, k={2: 0xFFFF}, xmm={17: OLD, 3: SRC2, 4: OTHER})
                m.step(dec(mod, [0x62, 0xE2, 0xE5, 0x0A, 0x83, 0xCC]))
                self.assertEqual(m.xmm[17], EXPECT2)
                m = machine(mod, k={2: 0xAAAA}, xmm={17: SRC, 4: OTHER})
                m.step(dec(mod, [0x62, 0xE2, 0xF5, 0x02, 0x83, 0xCC]))
                self.assertEqual(m.xmm[17], model(SRC, OTHER, SRC, 0xAAAA, 0))
                m = machine(mod, k={2: 0x5555}, xmm={17: OTHER, 3: SRC})
                m.step(dec(mod, [0x62, 0xA2, 0xE5, 0x0A, 0x83, 0xC9]))
                self.assertEqual(m.xmm[17], model(SRC, OTHER, OTHER, 0x5555, 0))
                m = machine(mod, k={5: 0x0F0F}, xmm={25: OLD, 8: SRC, 9: OTHER})
                m.step(dec(mod, [0x62, 0x42, 0xBD, 0x8D, 0x83, 0xC9]))
                self.assertEqual(m.xmm[25], model(SRC, OTHER, OLD, 0x0F0F, 1))
if __name__ == "__main__": unittest.main()
