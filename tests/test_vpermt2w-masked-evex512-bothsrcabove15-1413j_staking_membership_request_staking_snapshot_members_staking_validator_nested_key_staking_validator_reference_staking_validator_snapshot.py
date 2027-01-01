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
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
S1 = [59931, 61515, 13329, 58245, 15706, 42109, 18467, 36947, 19330, 51807, 43095, 57512, 38089, 5492, 20862, 34620, 47586, 59399, 5387, 46841, 21323, 56709, 2984, 48595, 22965, 60976, 54780, 54367, 31418, 37324, 44307, 50947]
S2 = [62891, 23571, 15008, 13611, 14703, 45008, 21245, 48320, 45117, 41984, 52922, 55967, 12849, 38681, 1092, 23369, 14648, 29917, 32300, 50305, 40670, 50023, 12096, 61287, 7052, 28137, 37103, 35057, 17370, 27602, 57320, 5685]
OLD = [0, 31, 32, 63, 65489, 65520, 53997, 45684, 23803, 53122, 841, 29072, 28247, 35166, 35429, 12780, 32883, 52410, 28097, 45448, 7695, 55638, 26205, 13796, 3627, 17778, 61177, 6720, 23559, 35598, 19605, 6364]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            sel = old[lane] & 0x3F
            out.append((s2 if sel & 0x20 else s1)[sel & 0x1F])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 125, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 125, 210], 2, ('x', 18), 282, 6), ([98, 50, 133, 199, 125, 248], 15, ('x', 16), 511, 6), ([98, 146, 253, 65, 125, 199], 0, ('x', 31), 257, 6), ([98, 50, 181, 67, 125, 204], 9, ('x', 20), 403, 6), ([98, 18, 221, 197, 125, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 70, 125, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 68, 125, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 66, 125, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 65, 125, 201], 1, ('x', 17), 273, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2w", ("x", a), b, 16, cc, size))
                base = [98, 178, 245, 66, 125, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 124), (4, 126), (4, 130), (4, 0), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 267390960, 8589934591, 8589934591]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 178, 245, 66, 125, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S1, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 178, 245, 194, 125, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xFFFF0000}, zmm={15: pack(OLD), 31: pack(S1), 16: pack(S2)})
                m.step(dec(mod, [98, 50, 133, 199, 125, 248]))
                self.assertEqual(m.zmm[15], model(S1, S2, OLD, 0xFFFF0000, 1))
                m = machine(mod, k={1: 0x0F0F0F0F}, zmm={0: pack(OLD), 16: pack(S1), 31: pack(S2)})
                m.step(dec(mod, [98, 146, 253, 65, 125, 199]))
                self.assertEqual(m.zmm[0], model(S1, S2, OLD, 0x0F0F0F0F, 0))
                m = machine(mod, k={3: 0xAAAAAAAA}, zmm={9: pack(OLD), 25: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 50, 181, 67, 125, 204]))
                self.assertEqual(m.zmm[9], model(S1, S2, OLD, 0xAAAAAAAA, 0))
                # alias: both tables are zmm17, index in zmm1
                m = machine(mod, k={1: 0xB0B0B0B0}, zmm={1: pack(OLD), 17: pack(S1)})
                m.step(dec(mod, [98, 178, 245, 65, 125, 201]))
                self.assertEqual(m.zmm[1], model(S1, S1, OLD, 0xB0B0B0B0, 0))
    def test_anchors(self):
        for mod in MODULES:
            # index 0 -> S1[0], 31 -> S1[31], 32 -> S2[0], 63 -> S2[31]
            m = machine(mod, k={2: 0xF}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 66, 125, 210]))
            got = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in range(4)]
            self.assertEqual(got, [S1[0], S1[31], S2[0], S2[31]])
            # junk high index bits ignored: lane4 sel 17, lane5 sel 48
            m = machine(mod, k={2: 0x30}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 66, 125, 210]))
            got = [(m.zmm[2] >> (16 * i)) & 0xFFFF for i in (4, 5)]
            self.assertEqual(got, [S1[17], S2[16]])
            # mask 0 merging keeps old, zeroing clears
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 66, 125, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 194, 125, 210])); self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
