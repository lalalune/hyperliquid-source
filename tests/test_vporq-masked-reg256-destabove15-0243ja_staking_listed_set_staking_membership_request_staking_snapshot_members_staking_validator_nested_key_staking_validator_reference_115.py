import sys, unittest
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

SRC1 = [0xFF00FF00FF00FF00, 0x0F0F0F0F0F0F0F0F, 0, 0xAAAAAAAAAAAAAAAA]
SRC2 = [0xFF00FF00FF00FF, 0xF0F0F0F0F0F0F0F0, 0x123456789ABCDEF0, 0x5555555555555555]
OLD = [10, 20, 30, 40]

def model(s1, s2, old, mask, z):
    out = []
    for i in range(4):
        if mask >> i & 1:
            out.append((s1[i] | s2[i]) & 0xFFFFFFFFFFFFFFFF)
        elif z:
            out.append(0)
        else:
            out.append(old[i])
    return pack(out)

class MaskedReg256DestAbove15Vporq(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0xE5, 0x2A, 0xEB, 0xCC], 17, ("x", 4), 3 | 2 << 5, 6), ([0x62, 0x21, 0xE5, 0xA7, 0xEB, 0xFC], 31, ("x", 20), 19 | 7 << 5 | 1 << 8, 6), ([0x62, 0xE1, 0xFD, 0x29, 0xEB, 0xC0], 16, ("x", 0), 0 | 1 << 5, 6), ([0x62, 0xE1, 0xE5, 0xAA, 0xEB, 0xCC], 17, ("x", 4), 3 | 2 << 5 | 1 << 8, 6), ([0x62, 0x81, 0x9D, 0x22, 0xEB, 0xCF], 17, ("x", 31), 28 | 2 << 5, 6), ([0x62, 0x21, 0x85, 0x2B, 0xEB, 0xC0], 24, ("x", 16), 15 | 3 << 5, 6), ([0x62, 0x41, 0xBD, 0xAD, 0xEB, 0xC9], 25, ("x", 9), 8 | 5 << 5 | 1 << 8, 6), ([0x62, 0xA1, 0x85, 0x26, 0xEB, 0xE1], 20, ("x", 17), 31 | 6 << 5, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vporq", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE1, 0xE5, 0x2A, 0xEB, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE2), (1, 0xE0), (1, 0xE9), (1, 0xE5), (2, 0x65), (2, 0xE1), (2, 0xE4), (2, 0xE6), (2, 0xE7), (3, 0x0A), (3, 0x4A), (3, 0x6A), (3, 0x3A), (3, 0x28), (4, 0xFE), (4, 0xEC), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xF, 0xA, 0x5, 0x9, 0x6, 0x3, 0xC]:
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 3: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x2A, 0xEB, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 0), mask)
                    self.assertEqual(m.xmm[17], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), mask)
                    m = machine(mod, k={2: mask}, ymm={17: pack(OLD) | (0xFF << 256), 3: pack(SRC1), 4: pack(SRC2)})
                    m.step(dec(mod, [0x62, 0xE1, 0xE5, 0xAA, 0xEB, 0xCC]))
                    self.assertEqual(m.zmm[17], model(SRC1, SRC2, OLD, mask, 1), mask)
                # OR lanes: complementary patterns give all-ones, 0|src2 passes through
                m = machine(mod, k={2: 0xF}, ymm={17: pack(OLD), 3: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0xE5, 0x2A, 0xEB, 0xCC]))
                self.assertEqual(m.zmm[17] & 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
                self.assertEqual((m.zmm[17] >> 64) & 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
                self.assertEqual((m.zmm[17] >> 128) & 0xFFFFFFFFFFFFFFFF, 0x123456789ABCDEF0)
                self.assertEqual((m.zmm[17] >> 192) & 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF)
                # destination aliasing first source
                m = machine(mod, k={2: 0xA}, ymm={17: pack(SRC1), 4: pack(SRC2)})
                m.step(dec(mod, [0x62, 0xE1, 0xF5, 0x22, 0xEB, 0xCC]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC1, 0xA, 0))
                # destination aliasing second source
                m = machine(mod, k={2: 0x5}, ymm={17: pack(SRC2), 3: pack(SRC1)})
                m.step(dec(mod, [0x62, 0xA1, 0xE5, 0x2A, 0xEB, 0xC9]))
                self.assertEqual(m.zmm[17], model(SRC1, SRC2, SRC2, 0x5, 0))
                m = machine(mod, k={5: 0x9}, ymm={25: pack(OLD), 8: pack(SRC1), 9: pack(SRC2)})
                m.step(dec(mod, [0x62, 0x41, 0xBD, 0xAD, 0xEB, 0xC9]))
                self.assertEqual(m.zmm[25], model(SRC1, SRC2, OLD, 0x9, 1))
if __name__ == "__main__": unittest.main()
