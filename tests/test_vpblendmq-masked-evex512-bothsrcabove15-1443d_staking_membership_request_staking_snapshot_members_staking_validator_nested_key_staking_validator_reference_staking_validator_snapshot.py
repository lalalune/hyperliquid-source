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
OLD = [81985529216486895, 1311768467463790336, 2541551405711093777, 3771334343958397218, 5001117282205700659, 6230900220453004100, 7460683158700307541, 8690466096947610982]
S1 = [11936128518282651045, 11863788345444574372, 12080808863958804391, 12008468691120727718, 11646767826930344353, 11574427654092267680, 11791448172606497699, 11719107999768421026]
S2 = [6510615555426900570, 7740398493674204011, 8970181431921507452, 10199964370168810893, 11429747308416114334, 12659530246663417775, 13889313184910721216, 15119096123158024657]
def model(s1, s2, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(s2[lane])
        elif z: out.append(0)
        else: out.append(s1[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 100, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 100, 210], 2, ('x', 18), 282, 6), ([98, 50, 133, 199, 100, 248], 15, ('x', 16), 511, 6), ([98, 146, 253, 65, 100, 199], 0, ('x', 31), 257, 6), ([98, 50, 181, 67, 100, 204], 9, ('x', 20), 403, 6), ([98, 18, 221, 197, 100, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 70, 100, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 68, 100, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 66, 100, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 65, 100, 201], 1, ('x', 17), 273, 6), ([98, 178, 253, 65, 100, 232], 5, ('x', 16), 257, 6), ([98, 18, 133, 71, 100, 215], 10, ('x', 31), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpblendmq", ("x", a), b, 64, cc, size))
                base = [98, 178, 245, 66, 100, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 99), (4, 101), (4, 102), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 15, 1279, 60]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 178, 245, 66, 100, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S1, S2, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S1), 18: pack(S2)})
                    m.step(dec(mod, [98, 178, 245, 194, 100, 210]))
                    self.assertEqual(m.zmm[2], model(S1, S2, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xAA}, zmm={15: pack(OLD), 31: pack(S1), 16: pack(S2)})
                m.step(dec(mod, [98, 50, 133, 199, 100, 248]))
                self.assertEqual(m.zmm[15], model(S1, S2, 0xAA, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(S1), 31: pack(S2)})
                m.step(dec(mod, [98, 146, 253, 65, 100, 199]))
                self.assertEqual(m.zmm[0], model(S1, S2, 0x55, 0))
                m = machine(mod, k={3: 0x81}, zmm={9: pack(OLD), 25: pack(S1), 20: pack(S2)})
                m.step(dec(mod, [98, 50, 181, 67, 100, 204]))
                self.assertEqual(m.zmm[9], model(S1, S2, 0x81, 0))
                m = machine(mod, k={1: 0xAA}, zmm={1: pack(OLD), 17: pack(S1)})
                m.step(dec(mod, [98, 178, 245, 65, 100, 201]))
                self.assertEqual(m.zmm[1], model(S1, S1, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 66, 100, 210]))
            self.assertEqual(m.zmm[2], pack(S1))
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 66, 100, 210]))
            self.assertEqual(m.zmm[2], pack(S2))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 194, 100, 210]))
            self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x01}, zmm={2: pack(OLD), 17: pack(S1), 18: pack(S2)})
            m.step(dec(mod, [98, 178, 245, 66, 100, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, S2[0])
            self.assertEqual(m.zmm[2] >> 64 & 0xFFFFFFFFFFFFFFFF, S1[1])
if __name__ == "__main__": unittest.main()
