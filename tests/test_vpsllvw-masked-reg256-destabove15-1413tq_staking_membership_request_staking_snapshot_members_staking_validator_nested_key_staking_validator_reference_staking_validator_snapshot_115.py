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

def machine(mod, k=None, ymm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (ymm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m

def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

S1 = [0x0001, 0x8001, 0xFFFF, 0x1234, 0x00FF, 0xAAAA, 0x5555, 0x0000, 0x7FFF, 0x0002, 0xF0F0, 0x0F0F, 0x1357, 0x2468, 0x8000, 0x0003]
S2 = [0, 1, 15, 16, 8, 0xFFFF, 4, 3, 2, 14, 7, 9, 0x0010, 0x8000, 15, 5]
OLD = [0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888, 0x9999, 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD, 0xEEEE, 0xFFFF, 0x0000]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(16):
        if mask >> lane & 1:
            c = s2[lane] & 0xFFFF
            out.append(0 if c > 15 else ((s1[lane] & 0xFFFF) << c) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[lane])
    return packw(out)

class MaskedReg256DestAbove15Vpsllvw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE2, 0xD5, 0x2A, 0x12, 0xCC], 17, ("x", 4), 82, 6), ([0x62, 0xE2, 0xD5, 0xAA, 0x12, 0xCC], 17, ("x", 4), 90, 6), ([0x62, 0x22, 0xDD, 0xA7, 0x12, 0xFC], 31, ("x", 20), 335, 6), ([0x62, 0xE2, 0xFD, 0x29, 0x12, 0xC0], 16, ("x", 0), 1, 6), ([0x62, 0x82, 0xD5, 0x2A, 0x12, 0xCF], 17, ("x", 31), 82, 6), ([0x62, 0x22, 0xFD, 0x23, 0x12, 0xC0], 24, ("x", 16), 259, 6), ([0x62, 0x42, 0xB5, 0xAD, 0x12, 0xC9], 25, ("x", 9), 157, 6), ([0x62, 0xC2, 0xF5, 0x26, 0x12, 0xE1], 20, ("x", 9), 278, 6), ([0x62, 0xA2, 0xF5, 0x22, 0x12, 0xC9], 17, ("x", 17), 274, 6), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpsllvw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE2, 0xD5, 0x2A, 0x12, 0xCC]
                bad = []
                for idx, val in [(1, 0xF2), (1, 0xE3), (1, 0xE1), (1, 0xE0), (1, 0xE6), (1, 0xEA), (2, 0x55), (2, 0xD4), (2, 0xD6), (2, 0xD1), (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x3A), (4, 0x10), (4, 0x11), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x0FF0, 0x1234, 0x1FFFF, 0xFFFFFFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [0x62, 0xE2, 0xD5, 0x2A, 0x12, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [0x62, 0xE2, 0xD5, 0xAA, 0x12, 0xCC]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xAAAA}, ymm={17: packw(S2)})
                m.step(dec(mod, [0x62, 0xA2, 0xF5, 0x22, 0x12, 0xC9]))
                self.assertEqual(m.zmm[17], model(S2, S2, S2, 0xAAAA, 0))
                m = machine(mod, k={5: 0x0FF0}, ymm={25: packw(OLD), 9: packw(S2)})
                m.step(dec(mod, [0x62, 0x42, 0xB5, 0xAD, 0x12, 0xC9]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0x0FF0, 1))
if __name__ == "__main__": unittest.main()
