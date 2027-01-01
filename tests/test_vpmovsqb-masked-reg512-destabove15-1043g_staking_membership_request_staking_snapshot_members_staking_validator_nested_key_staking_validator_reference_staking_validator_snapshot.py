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
        m.zmm[i] = v & ((1 << 512) - 1); m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def packb(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFF) << (8 * i)
    return out
def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
S1 = [127, -128, 1000, -1000, 0, 42, -42, 4611686018427387904]
S2 = [127, 128, -128, -129, 9223372036854775807, -9223372036854775808, 0, -1]
OLD = [160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175]
def sat(q):
    return max(-128, min(127, q)) & 0xFF
def model(src, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(sat(src[i]))
        elif z: out.append(0)
        else: out.append(old[i])
    return packb(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 126, 74, 34, 225], 17, ('x', 4), 2, 6), ([98, 178, 126, 202, 34, 225], 17, ('x', 4), 10, 6), ([98, 130, 126, 207, 34, 231], 31, ('x', 20), 15, 6), ([98, 178, 126, 73, 34, 192], 16, ('x', 0), 1, 6), ([98, 34, 126, 74, 34, 249], 17, ('x', 31), 2, 6), ([98, 130, 126, 75, 34, 192], 24, ('x', 16), 3, 6), ([98, 18, 126, 205, 34, 201], 25, ('x', 9), 13, 6), ([98, 162, 126, 78, 34, 204], 20, ('x', 17), 6, 6), ([98, 162, 126, 74, 34, 201], 17, ('x', 17), 2, 6), ([98, 2, 126, 76, 34, 230], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovsqb", ("x", a), b, 8, cc, size))
                base = [98, 178, 126, 74, 34, 225]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 186), (1, 182), (2, 254), (2, 122), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 33), (4, 35), (4, 0), (4, 255), (5, 33), (5, 97), (5, 161)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 4095, 5, 240, 65280]:
                    m = machine(mod, k={2: mask}, zmm={17: packb(OLD) | (0xFF << 128), 4: packq(S2)})
                    m.step(dec(mod, [98, 178, 126, 74, 34, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packb(OLD) | (0xFF << 128), 4: packq(S2)})
                    m.step(dec(mod, [98, 178, 126, 202, 34, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                alias_old = [(packq(S1) >> (8 * i)) & 0xFF for i in range(8)]
                m = machine(mod, k={2: 0xb0}, zmm={17: packq(S1)})
                m.step(dec(mod, [98, 162, 126, 74, 34, 201]))
                self.assertEqual(m.zmm[17], model(S1, alias_old, 0xb0, 0))
                m = machine(mod, k={5: 0xc0}, zmm={25: packb(OLD), 9: packq(S2)})
                m.step(dec(mod, [98, 18, 126, 205, 34, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0, 1))
                m = machine(mod, k={7: 0xf0}, zmm={31: packb(OLD), 20: packq(S1)})
                m.step(dec(mod, [98, 130, 126, 207, 34, 231]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0, 1))
    def test_anchors(self):
        for mod in MODULES:
            # signed saturation boundaries: 127,128,-128,-129, huge pos/neg, 0, -1
            m = machine(mod, k={2: 0xFF}, zmm={17: packb(OLD), 4: packq(S2)})
            m.step(dec(mod, [98, 178, 126, 74, 34, 225]))
            self.assertEqual([m.xmm[17] >> (8*i) & 0xFF for i in range(8)],
                             [0x7F, 0x7F, 0x80, 0x80, 0x7F, 0x80, 0x00, 0xFF])
            # bits 64 and above zeroed even when old dest was all ones there
            self.assertEqual(m.xmm[17] >> 64, 0)
            self.assertEqual(m.zmm[17] >> 64, 0)
            # lone mask bit 7 takes qword 7, rest zeroed with {z}
            m = machine(mod, k={2: 1 << 7}, zmm={17: packb(OLD), 4: packq(S2)})
            m.step(dec(mod, [98, 178, 126, 202, 34, 225]))
            self.assertEqual(m.xmm[17], sat(S2[7]) << (8*7))
            # mask bits above 7 ignored: merging keeps old low 8 bytes, upper zeroed
            m = machine(mod, k={2: 0xFF00}, zmm={17: packb(OLD), 4: packq(S2)})
            m.step(dec(mod, [98, 178, 126, 74, 34, 225]))
            self.assertEqual(m.xmm[17], packb(OLD[:8]))
if __name__ == "__main__": unittest.main()
