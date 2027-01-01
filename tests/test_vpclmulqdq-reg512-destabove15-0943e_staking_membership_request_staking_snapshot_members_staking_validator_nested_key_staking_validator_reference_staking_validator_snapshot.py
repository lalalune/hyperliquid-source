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
def machine(mod, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    return m
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
    return out
S1 = [2, 3, 9223372036854775808, 2, 18446744073709551615, 1311768467463790320, 0, 12297829382473034410]
S2 = [3, 255, 2, 9223372036854775808, 1085102592571150095, 1229782938247303441, 16045690984503098046, 6148914691236517205]
OLD = [1229782938247303441, 1229782938247303441, 1229782938247303441, 1229782938247303441, 1229782938247303441, 1229782938247303441, 1229782938247303441, 1229782938247303441]
def clmul(a, b):
    out = 0
    for i in range(64):
        if b >> i & 1: out ^= a << i
    return out & ((1 << 128) - 1)
def model(s1, s2, imm):
    out = 0
    for lane in range(4):
        a = s1[2 * lane + (1 if imm & 1 else 0)]
        b = s2[2 * lane + (1 if imm & 0x10 else 0)]
        out |= clmul(a, b) << (128 * lane)
    return out
class Reg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 227, 85, 72, 68, 204, 17], 17, ('x', 4), 8784, 7), ([98, 227, 85, 72, 68, 204, 228], 17, ('x', 4), 116816, 7), ([98, 35, 125, 64, 68, 252, 1], 31, ('x', 20), 768, 7), ([98, 227, 125, 72, 68, 192, 255], 16, ('x', 0), 130560, 7), ([98, 131, 85, 72, 68, 207, 78], 17, ('x', 31), 40016, 7), ([98, 35, 125, 64, 68, 192, 27], 24, ('x', 16), 14080, 7), ([98, 67, 53, 72, 68, 201, 147], 25, ('x', 9), 75408, 7), ([98, 163, 117, 64, 68, 225, 39], 20, ('x', 17), 20240, 7), ([98, 163, 117, 64, 68, 201, 177], 17, ('x', 17), 90896, 7), ([98, 3, 29, 64, 68, 244, 108], 30, ('x', 28), 55744, 7)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpclmulqdq", ("x", a), b, 64, cc, size))
                # WIG: W1 variant of base also decodes identically
                w1 = list([98, 227, 85, 72, 68, 204, 17]); w1[2] |= 0x80
                r = dec(mod, w1)
                self.assertEqual((r.op, r.a, r.b, r.cc), ("vpclmulqdq", ("x", 17), ("x", 4), 5 << 4 | 0x11 << 9))
                base = [98, 227, 85, 72, 68, 204, 17]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 226), (1, 243), (2, 81), (2, 84), (2, 86), (2, 87), (3, 8), (3, 40), (3, 104), (3, 88), (3, 73), (3, 74), (3, 79), (3, 200), (4, 67), (4, 69), (4, 0), (4, 255), (5, 12), (5, 76), (5, 140)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, imm in [([98, 227, 85, 72, 68, 204, 17], 0x11), ([98, 227, 85, 72, 68, 204, 228], 0xE4)]:
                    m = machine(mod, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(S1), 4: pack(S2)})
                    m.step(dec(mod, raw))
                    self.assertEqual(m.zmm[17], model(S1, S2, imm), hex(imm))
                    self.assertEqual(m.xmm[17], model(S1, S2, imm) & ((1 << 128) - 1), hex(imm))
                m = machine(mod, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 163, 117, 64, 68, 201, 177]))
                self.assertEqual(m.zmm[17], model(S1, S1, 0xB1))
                m = machine(mod, zmm={25: pack(OLD), 9: pack(S2)})
                m.step(dec(mod, [98, 67, 53, 72, 68, 201, 147]))
                self.assertEqual(m.zmm[25], model(S2, S2, 0x93))
                m = machine(mod, zmm={31: pack(OLD), 16: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 35, 125, 64, 68, 252, 1]))
                self.assertEqual(m.zmm[31], model(S1, S2, 0x01))
    def test_anchors(self):
        # Known carry-less products, lane 0, via base encoding
        # (imm8[0]/imm8[4] select high/high for 0x11; junk bits ignored).
        anchors = [(2, 3, 0x11, 6), (3, 3, 0x11, 5),
                   (1 << 63, 2, 0x11, 1 << 64),
                   (1 << 63, 1 << 63, 0x11, 1 << 126),
                   (0xFF, 0xFF, 0x11, 0x5555),
                   (0, 0xFFFFFFFFFFFFFFFF, 0x11, 0),
                   (1, 0xFFFFFFFFFFFFFFFF, 0x11, 0xFFFFFFFFFFFFFFFF),
                   (2, 3, 0xFF, 6), (2, 3, 0xFE, None)]
        for mod in MODULES:
            for a, b, imm, want in anchors:
                # place a/b in both qwords of lane 0 so any select picks them,
                # except the 0xFE case checks low(src1)/high(src2) selection below
                s1 = [a, a] + [0] * 6; s2 = [b, b] + [0] * 6
                if want is None:
                    s1 = [7, 2] + [0] * 6; s2 = [3, 11] + [0] * 6; want = clmul(7, 11)
                m = machine(mod, zmm={17: pack(OLD), 5: pack(s1), 4: pack(s2)})
                m.step(dec(mod, [0x62, 0xE3, 0x55, 0x48, 0x44, 0xCC, imm]))
                self.assertEqual(m.zmm[17] & ((1 << 128) - 1), want, (hex(a), hex(b), hex(imm)))
                self.assertEqual(m.zmm[17] >> 128, 0)
if __name__ == "__main__": unittest.main()
