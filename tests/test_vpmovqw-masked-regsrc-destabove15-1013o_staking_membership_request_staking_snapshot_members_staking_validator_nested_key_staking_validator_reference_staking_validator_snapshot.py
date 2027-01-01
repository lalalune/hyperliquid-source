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
def packq(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & ((1<<64)-1)) << (64 * i)
    return out
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
S1 = [16045481047390949940, 16045481047390954309, 16045481047390958678, 16045481047390963047, 16045481047390967416, 16045481047390971785, 16045481047390976154, 16045481047390980523]
S2 = [1311768464867753984, 1311768464867754241, 1311768464867754498, 1311768464867754755, 1311768464867755012, 1311768464867755269, 1311768464867755526, 1311768464867755783]
OLD = [40960, 40961, 40962, 40963, 40964, 40965, 40966, 40967]
def model(src, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(src[i] & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return packw(out)
class MaskedRegSrcDestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 126, 74, 52, 233], 17, ('x', 5), 2, 6), ([98, 178, 126, 202, 52, 233], 17, ('x', 5), 10, 6), ([98, 130, 126, 207, 52, 231], 31, ('x', 20), 15, 6), ([98, 178, 126, 73, 52, 192], 16, ('x', 0), 1, 6), ([98, 34, 126, 74, 52, 249], 17, ('x', 31), 2, 6), ([98, 130, 126, 75, 52, 192], 24, ('x', 16), 3, 6), ([98, 18, 126, 205, 52, 201], 25, ('x', 9), 13, 6), ([98, 162, 126, 78, 52, 204], 20, ('x', 17), 6, 6), ([98, 162, 126, 74, 52, 201], 17, ('x', 17), 2, 6), ([98, 2, 126, 76, 52, 230], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovqw", ("x", a), b, 16, cc, size))
                base = [98, 178, 126, 74, 52, 233]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 182), (1, 186), (2, 254), (2, 122), (2, 6), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 53), (4, 51), (4, 0), (4, 255), (5, 41), (5, 105), (5, 169)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 5, 240, 15]:
                    m = machine(mod, k={2: mask}, zmm={17: packw(OLD) | (0xFF << 128), 5: packq(S2)})
                    m.step(dec(mod, [98, 178, 126, 74, 52, 233]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packw(OLD) | (0xFF << 128), 5: packq(S2)})
                    m.step(dec(mod, [98, 178, 126, 202, 52, 233]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={2: 0xb0}, zmm={17: packq(S1)})
                m.step(dec(mod, [98, 162, 126, 74, 52, 201]))
                old_alias = [(packq(S1) >> (16*i)) & 0xFFFF for i in range(8)]
                self.assertEqual(m.zmm[17], model(S1, old_alias, 0xb0, 0))
                m = machine(mod, k={5: 0xc5}, zmm={25: packw(OLD), 9: packq(S2)})
                m.step(dec(mod, [98, 18, 126, 205, 52, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc5, 1))
                m = machine(mod, k={7: 0xf3}, zmm={31: packw(OLD), 20: packq(S1)})
                m.step(dec(mod, [98, 130, 126, 207, 52, 231]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf3, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0b101}, zmm={17: packw(OLD), 5: packq(S2)})
            m.step(dec(mod, [98, 178, 126, 74, 52, 233]))
            self.assertEqual([m.zmm[17] >> (16*i) & 0xFFFF for i in range(4)], [S2[0] & 0xFFFF, OLD[1], S2[2] & 0xFFFF, OLD[3]])
            m = machine(mod, k={2: 1 << 7}, zmm={17: packw(OLD), 5: packq(S2)})
            m.step(dec(mod, [98, 178, 126, 202, 52, 233]))
            self.assertEqual(m.zmm[17], (S2[7] & 0xFFFF) << (16*7))
if __name__ == "__main__": unittest.main()
