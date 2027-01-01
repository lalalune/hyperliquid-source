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
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
S1 = [0x3FF0000000000000 + i * 0x111111111111 for i in range(8)]
S2 = [0x4000000000000000 + i * 0x222222222222 for i in range(8)]
OLD = [0xC000000000000000 + i * 0x333333333333 for i in range(8)]
def model(s1, s2, old, mask, z, imm):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            out.append(s2[lane % 4] if (lane < 4) != bool(imm) else s1[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 227, 213, 74, 26, 204, 1], 17, ('x', 4), 594, 7), ([98, 227, 213, 74, 26, 204, 0], 17, ('x', 4), 82, 7), ([98, 227, 213, 202, 26, 204, 1], 17, ('x', 4), 602, 7), ([98, 227, 253, 73, 26, 192, 0], 16, ('x', 0), 1, 7), ([98, 35, 253, 199, 26, 252, 1], 31, ('x', 20), 783, 7), ([98, 35, 213, 197, 26, 204, 0], 25, ('x', 20), 349, 7), ([98, 35, 133, 199, 26, 249, 1], 31, ('x', 17), 1023, 7), ([98, 131, 245, 70, 26, 231, 0], 20, ('x', 31), 278, 7), ([98, 163, 245, 66, 26, 201, 1], 17, ('x', 17), 786, 7), ([98, 35, 253, 67, 26, 192, 1], 24, ('x', 16), 771, 7), ([98, 67, 157, 68, 26, 244, 0], 30, ('x', 12), 452, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vinsertf64x4", ("x", a), b, 64, cc, size))
                base = [98, 227, 213, 74, 26, 204, 1]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (1, 231), (1, 235), (2, 85), (2, 209), (2, 212), (2, 214), (2, 215), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 0), (4, 24), (4, 56), (5, 12), (5, 76), (5, 140), (6, 2), (6, 128), (6, 255), (6, 3)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base); bad.append([0xF2] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x3C, 0x1FF, 0xFFFF]:
                    for raw, z, imm in [([98, 227, 213, 74, 26, 204, 1], 0, 1), ([98, 227, 213, 74, 26, 204, 0], 0, 0), ([98, 227, 213, 202, 26, 204, 1], 1, 1)]:
                        m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                        m.step(dec(mod, raw))
                        self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, z, imm), (hex(mask), raw))
                        self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, z, imm) & ((1 << 128) - 1), hex(mask))
                m = machine(mod, k={2: 0xB0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 245, 66, 26, 201, 1]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0, 0, 1))
                m = machine(mod, k={5: 0xC3}, zmm={25: pack(OLD), 21: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 35, 213, 197, 26, 204, 0]))
                self.assertEqual(m.zmm[25], model(S1, S2, OLD, 0xC3, 1, 0))
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(S1), 17: pack(S2)})
                m.step(dec(mod, [98, 35, 133, 199, 26, 249, 1]))
                self.assertEqual(m.zmm[31], model(S1, S2, S1, 0xF0, 1, 1))
                m = machine(mod, k={1: 0xFF}, zmm={16: pack(OLD), 0: pack(S2)})
                m.step(dec(mod, [98, 227, 253, 73, 26, 192, 0]))
                self.assertEqual(m.zmm[16], model(S2, S2, OLD, 0xFF, 0, 0))
if __name__ == "__main__": unittest.main()
