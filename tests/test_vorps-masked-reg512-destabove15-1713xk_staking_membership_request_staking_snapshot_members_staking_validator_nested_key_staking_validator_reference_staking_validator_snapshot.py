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

def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out

S1 = [0, 1, 0xFFFFFFFF, 0x80000000, 0x0F0F0F0F, 0x12345678, 0xAAAAAAAA, 0x0000FFFF, 0xFFFF0000, 0x7F800000, 0xFF800000, 0x3F800000, 2, 0x55555555, 0x00000001, 0xDEADBEEF]
S2 = [0, 0xFFFFFFFF, 2, 0x7FFFFFFF, 0xF0F0F0F0, 0x87654321, 0x55555555, 0xFFFF0000, 0x0000FFFF, 0x00000000, 0x7FC00000, 0xBF800000, 3, 0xAAAAAAAA, 0x80000000, 0x01020304]
OLD = [0x11111111, 0x22222222, 0x33333333, 0x44444444, 0x55555555, 0x66666666, 0x77777777, 0x88888888, 0x99999999, 0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD, 0xEEEEEEEE, 0xF0F0F0F0, 0x0F0F0F0F]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1: out.append(s1[lane] | s2[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return packd(out)

class MaskedReg512DestAbove15Vorps(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE1, 0x54, 0x4A, 0x56, 0xCC], 17, ("x", 4), 82, 6), ([0x62, 0xE1, 0x54, 0xCA, 0x56, 0xCC], 17, ("x", 4), 90, 6), ([0x62, 0x21, 0x5C, 0x47, 0x56, 0xFC], 31, ("x", 20), 327, 6), ([0x62, 0xE1, 0x7C, 0x49, 0x56, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x81, 0x54, 0x4A, 0x56, 0xCF], 17, ("x", 31), 82, 6), ([0x62, 0x21, 0x7C, 0x43, 0x56, 0xC0], 24, ("x", 16), 259, 6), ([0x62, 0x01, 0x34, 0xCD, 0x56, 0xCF], 25, ("x", 31), 157, 6), ([0x62, 0xA1, 0x74, 0x46, 0x56, 0xE1], 20, ("x", 17), 278, 6), ([0x62, 0xA1, 0x74, 0x42, 0x56, 0xC9], 17, ("x", 17), 274, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vorps", ("x", a), b, 64, cc, size))
                base = [0x62, 0xE1, 0x54, 0x4A, 0x56, 0xCC]
                bad = []
                for idx, val in [(1, 0xF1), (1, 0xE0), (1, 0xE2), (1, 0xE3), (1, 0xE9), (2, 0xD4), (2, 0x50), (2, 0x55), (2, 0x56), (2, 0x57), (3, 0x0A), (3, 0x2A), (3, 0x6A), (3, 0x5A), (3, 0x48), (4, 0x54), (4, 0x57), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x0FF0, 0x1FFFF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, zmm={17: packd(OLD) | (0xFF << 512), 5: packd(S1), 4: packd(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x54, 0x4A, 0x56, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packd(OLD) | (0xFF << 512), 5: packd(S1), 4: packd(S2)})
                    m.step(dec(mod, [0x62, 0xE1, 0x54, 0xCA, 0x56, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xA5A5}, zmm={17: packd(S1)})
                m.step(dec(mod, [0x62, 0xA1, 0x74, 0x42, 0x56, 0xC9]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xA5A5, 0))
                m = machine(mod, k={5: 0xC0C0}, zmm={25: packd(OLD), 9: packd(S2), 31: packd(S1)})
                m.step(dec(mod, [0x62, 0x01, 0x34, 0xCD, 0x56, 0xCF]))
                self.assertEqual(m.zmm[25], model(S2, S1, OLD, 0xC0C0, 1))
if __name__ == "__main__": unittest.main()
