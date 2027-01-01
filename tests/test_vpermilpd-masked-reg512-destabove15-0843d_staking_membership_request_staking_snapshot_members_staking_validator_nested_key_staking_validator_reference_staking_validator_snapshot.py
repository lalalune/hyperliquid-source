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
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
BITS = 64; LANES = 8; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S1 = [4607182418800017409, 4611686018427387906, 13830554455654793219, 13835058055282163716, 4602678819172646917, 4613937818241073158, 13826050856027422727, 4616189618054758408]
S2 = [4539628424389459985, 4609434218613702674, 13832806255468478483, 4604930618986332180, 4612811918334230549, 13836183955189006358, 4598175219545276439, 13763000461244235800]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def model(s1, s2, old, mask, z, imm8):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            sel = (imm8 & 1) if lane % 2 == 0 else (imm8 >> 4 & 1)
            out.append(s2[(lane & ~1) | sel])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                cases = [([98, 227, 253, 74, 5, 204, 85], 17, ('x', 4), 1362, 7), ([98, 227, 253, 202, 5, 204, 1], 17, ('x', 4), 26, 7), ([98, 35, 253, 207, 5, 252, 255], 31, ('x', 20), 4095, 7), ([98, 227, 253, 73, 5, 192, 0], 16, ('x', 0), 1, 7), ([98, 131, 253, 74, 5, 207, 16], 17, ('x', 31), 258, 7), ([98, 35, 253, 75, 5, 192, 165], 24, ('x', 16), 2643, 7), ([98, 67, 253, 205, 5, 201, 16], 25, ('x', 9), 269, 7), ([98, 163, 253, 78, 5, 225, 0], 20, ('x', 17), 6, 7), ([98, 163, 253, 74, 5, 201, 17], 17, ('x', 17), 274, 7), ([98, 3, 253, 76, 5, 244, 68], 30, ('x', 28), 1092, 7)]
                for raw, a, b, cc, size in cases:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermilpd", ("x", a), b, 64, cc, size))
                base = [98, 227, 253, 74, 5, 204, 85]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 125), (2, 249), (2, 252), (2, 254), (2, 255), (2, 133), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 6), (4, 4), (4, 0), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 65535]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 253, 74, 5, 204, 85]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 0, 0x55), hex(mask))
                    self.assertEqual(m.xmm[17], model(S1, S2, OLD, mask, 0, 0x55) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, [98, 227, 253, 202, 5, 204, 1]))
                    self.assertEqual(m.zmm[17], model(S1, S2, OLD, mask, 1, 0x01), hex(mask))
                m = machine(mod, k={2: 0xB0}, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 253, 74, 5, 201, 17]))
                self.assertEqual(m.zmm[17], model(S1, S1, S1, 0xB0, 0, 0x11))
                m = machine(mod, k={5: 0xC0}, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 253, 205, 5, 201, 16]))
                self.assertEqual(m.zmm[25], model(S2, S2, OLD, 0xC0, 1, 0x10))
                m = machine(mod, k={7: 0xF0}, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S1)})
                m.step(dec(mod, [98, 35, 253, 207, 5, 252, 255]))
                self.assertEqual(m.zmm[31], model(S1, S1, OLD, 0xF0, 1, 0xFF))
if __name__ == "__main__": unittest.main()
