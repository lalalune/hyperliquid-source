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

def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out

S1 = [0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFF, 0x1234, 0xABCD, 0x00FF, 0xFF00, 0x5555, 0xAAAA, 0x1357, 0x2468, 0x8001, 0x4000, 0xC000]
S2 = [0xFFFF, 0x8000, 0x0001, 0x7FFF, 0x0000, 0x4321, 0xDCBA, 0xFF00, 0x00FF, 0xAAAA, 0x5555, 0x7531, 0x8642, 0x7FFE, 0x0003, 0x000C]
OLD = [0xA0A0, 0xB1B1, 0xC2C2, 0xD3D3, 0xE4E4, 0xF5F5, 0x0606, 0x1717, 0x2828, 0x3939, 0x4A4A, 0x5B5B, 0x6C6C, 0x7D7D, 0x8E8E, 0x9F9F]
def model(s1, s2, old, mask, z, imm):
    count = imm & 15
    out = []
    for i in range(16):
        if mask >> i & 1: out.append((((s1[i] << 16) | s2[i]) << count >> 16) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return packw(out)

class MaskedReg256DestAbove15Vpshldw(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [ ([0x62, 0xE3, 0xD5, 0x2A, 0x70, 0xCC, 0x03], 17, ("x", 4), 1618, 7), ([0x62, 0xE3, 0xD5, 0xAA, 0x70, 0xCC, 0x03], 17, ("x", 4), 1626, 7), ([0x62, 0x23, 0xDD, 0xA7, 0x70, 0xFC, 0x0F], 31, ("x", 20), 8015, 7), ([0x62, 0xE3, 0xFD, 0x29, 0x70, 0xC0, 0x00], 16, ("x", 0), 1, 7), ([0x62, 0x83, 0xD5, 0x2A, 0x70, 0xCF, 0x08], 17, ("x", 31), 4178, 7), ([0x62, 0x23, 0xFD, 0x23, 0x70, 0xC0, 0x01], 24, ("x", 16), 771, 7), ([0x62, 0x43, 0xB5, 0xAD, 0x70, 0xC9, 0x07], 25, ("x", 9), 3741, 7), ([0x62, 0xA3, 0xF5, 0x26, 0x70, 0xE1, 0x03], 20, ("x", 17), 1814, 7), ([0x62, 0xA3, 0xF5, 0x22, 0x70, 0xC9, 0x03], 17, ("x", 17), 1810, 7), ]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size),
                        ("vpshldw", ("x", a), b, 32, cc, size))
                base = [0x62, 0xE3, 0xD5, 0x2A, 0x70, 0xCC, 0x03]
                bad = []
                for idx, val in [(1, 0xF3), (1, 0xE2), (1, 0xE1), (1, 0xE0), (1, 0xE7), (1, 0xEB), (2, 0x55), (2, 0xD4), (2, 0xD6), (2, 0xD1), (3, 0x28), (3, 0x0A), (3, 0x6A), (3, 0x3A), (4, 0x00), (4, 0xFF), (5, 0x4C), (5, 0x0C), (5, 0x8C)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)

    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFFFF, 0xAAAA, 0x5555, 0x8001, 0x1234, 0xF0F0, 0x0F0F, 0x1FFFF]:
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xD5, 0x2A, 0x70, 0xCC, 0x03]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 3), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 3) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, ymm={17: packw(OLD) | (0xFF << 256), 5: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xD5, 0xAA, 0x70, 0xCC, 0x03]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 3), hex(mask))
                for imm in [0, 1, 8, 15, 16, 17, 255]:
                    m = machine(mod, k={2: 0xFFFF}, ymm={17: packw(OLD), 5: packw(S1), 4: packw(S2)})
                    m.step(dec(mod, [0x62, 0xE3, 0xD5, 0x2A, 0x70, 0xCC, imm]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, 0xFFFF, 0, imm), imm)
                m = machine(mod, k={2: 0xA5A5}, ymm={17: packw(S1)})
                m.step(dec(mod, [0x62, 0xA3, 0xF5, 0x22, 0x70, 0xC9, 0x03]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xA5A5, 0, 3))
                m = machine(mod, k={5: 0xC3C3}, ymm={25: packw(OLD), 9: packw(S2)})
                m.step(dec(mod, [0x62, 0x43, 0xB5, 0xAD, 0x70, 0xC9, 0x07]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC3C3, 1, 7))
if __name__ == "__main__": unittest.main()
