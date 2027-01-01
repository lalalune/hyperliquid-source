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
def model(s1, s2):
    out = 0
    for i in range(8):
        if not (s1[i] & s2[i]): out |= 1 << i
    return out
S1 = [0xFFFFFFFFFFFFFFFF, 0x0F0F0F0F0F0F0F0F, 0, 1, 0xAAAAAAAAAAAAAAAA, 0x8000000000000000, 5, 0x1234567890ABCDEF]
S2 = [1, 0xF0F0F0F0F0F0F0F0, 0xFFFFFFFFFFFFFFFF, 0, 0x5555555555555555, 0x7FFFFFFFFFFFFFFF, 2, 0]
class Reg512SrcAbove15KDest(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 242, 246, 64, 39, 212], 2, ('x', 4), 17, 6), ([98, 178, 134, 64, 39, 252], 7, ('x', 20), 31, 6), ([98, 242, 254, 64, 39, 200], 1, ('x', 0), 16, 6), ([98, 146, 158, 64, 39, 199], 0, ('x', 31), 28, 6), ([98, 178, 190, 64, 39, 232], 5, ('x', 16), 24, 6), ([98, 210, 230, 64, 39, 217], 3, ('x', 9), 19, 6), ([98, 178, 246, 64, 39, 209], 2, ('x', 17), 17, 6), ([98, 146, 142, 64, 39, 246], 6, ('x', 30), 30, 6), ([98, 242, 182, 64, 39, 229], 4, ('x', 5), 25, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vptestnmq", ("k", a), b, 64, cc, size))
                base = [98, 242, 246, 64, 39, 212]
                bad = []
                for idx, val in [(1, 240), (1, 241), (1, 243), (1, 114), (1, 226), (1, 250), (1, 246), (2, 118), (2, 242), (2, 244), (2, 245), (2, 247), (3, 0), (3, 32), (3, 96), (3, 192), (3, 80), (3, 72), (3, 65), (3, 71), (4, 38), (4, 40), (4, 0), (4, 255), (5, 20), (5, 84), (5, 148)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                m = machine(mod, k={2: 0xFF}, zmm={17: pack(S1), 4: pack(S2)})
                m.step(dec(mod, [98, 242, 246, 64, 39, 212]))
                self.assertEqual(m.k[2], model(S1, S2))
                m = machine(mod, k={7: 0xFF}, zmm={31: pack(S2), 20: pack(S1)})
                m.step(dec(mod, [98, 178, 134, 64, 39, 252]))
                self.assertEqual(m.k[7], model(S2, S1))
                m = machine(mod, zmm={16: pack(S1), 0: pack(S2)})
                m.step(dec(mod, [98, 242, 254, 64, 39, 200]))
                self.assertEqual(m.k[1], model(S1, S2))
                m = machine(mod, zmm={28: pack(S1), 31: pack(S2)})
                m.step(dec(mod, [98, 146, 158, 64, 39, 199]))
                self.assertEqual(m.k[0], model(S1, S2))
                # same register both sources: bit set iff lane zero
                m = machine(mod, zmm={17: pack(S1)})
                m.step(dec(mod, [98, 178, 246, 64, 39, 209]))
                self.assertEqual(m.k[2], model(S1, S1))
    def test_anchors(self):
        for mod in MODULES:
            # all lanes AND nonzero -> 0; all zero AND -> 0xFF
            m = machine(mod, k={2: 0xFF}, zmm={17: (1 << 512) - 1, 4: (1 << 512) - 1})
            m.step(dec(mod, [98, 242, 246, 64, 39, 212]))
            self.assertEqual(m.k[2], 0)
            m = machine(mod, k={2: 0}, zmm={17: 0, 4: (1 << 512) - 1})
            m.step(dec(mod, [98, 242, 246, 64, 39, 212]))
            self.assertEqual(m.k[2], 0xFF)
            # lone zero-AND top lane sets only bit 7
            s1 = [1] * 7 + [0x8000000000000000]; s2 = [1] * 7 + [0x7FFFFFFFFFFFFFFF]
            m = machine(mod, zmm={17: pack(s1), 4: pack(s2)})
            m.step(dec(mod, [98, 242, 246, 64, 39, 212]))
            self.assertEqual(m.k[2], 1 << 7)
if __name__ == "__main__": unittest.main()
