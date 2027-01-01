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
class MaskedRegSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 126, 74, 52, 201], 1, ('x', 17), 2, 6), ([98, 226, 126, 202, 52, 201], 1, ('x', 17), 10, 6), ([98, 66, 126, 207, 52, 255], 15, ('x', 31), 15, 6), ([98, 226, 126, 73, 52, 192], 0, ('x', 16), 1, 6), ([98, 66, 126, 205, 52, 201], 9, ('x', 25), 13, 6), ([98, 66, 126, 75, 52, 192], 8, ('x', 24), 3, 6), ([98, 226, 126, 78, 52, 226], 2, ('x', 20), 6, 6), ([98, 66, 126, 204, 52, 246], 14, ('x', 30), 12, 6), ([98, 226, 126, 73, 52, 211], 3, ('x', 18), 1, 6), ([98, 66, 126, 79, 52, 228], 12, ('x', 28), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovqw", ("x", a), b, 16, cc, size))
                base = [98, 226, 126, 74, 52, 201]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 162), (1, 242), (1, 230), (1, 234), (2, 254), (2, 122), (2, 6), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 53), (4, 51), (4, 0), (4, 255), (5, 9), (5, 73), (5, 137)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 5, 240, 15]:
                    m = machine(mod, k={2: mask}, zmm={1: packw(OLD) | (0xFF << 128), 17: packq(S2)})
                    m.step(dec(mod, [98, 226, 126, 74, 52, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[1], model(S2, OLD, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={1: packw(OLD) | (0xFF << 128), 17: packq(S2)})
                    m.step(dec(mod, [98, 226, 126, 202, 52, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={5: 0xc5}, zmm={9: packw(OLD), 25: packq(S2)})
                m.step(dec(mod, [98, 66, 126, 205, 52, 201]))
                self.assertEqual(m.zmm[9], model(S2, OLD, 0xc5, 1))
                m = machine(mod, k={7: 0xf3}, zmm={15: packw(OLD), 31: packq(S1)})
                m.step(dec(mod, [98, 66, 126, 207, 52, 255]))
                self.assertEqual(m.zmm[15], model(S1, OLD, 0xf3, 1))
                m = machine(mod, k={1: 0xA5}, zmm={0: packw(OLD), 16: packq(S1)})
                m.step(dec(mod, [98, 226, 126, 73, 52, 192]))
                self.assertEqual(m.zmm[0], model(S1, OLD, 0xA5, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0b101}, zmm={1: packw(OLD), 17: packq(S2)})
            m.step(dec(mod, [98, 226, 126, 74, 52, 201]))
            self.assertEqual([m.zmm[1] >> (16*i) & 0xFFFF for i in range(4)], [S2[0] & 0xFFFF, OLD[1], S2[2] & 0xFFFF, OLD[3]])
            m = machine(mod, k={2: 1 << 7}, zmm={1: packw(OLD), 17: packq(S2)})
            m.step(dec(mod, [98, 226, 126, 202, 52, 201]))
            self.assertEqual(m.zmm[1], (S2[7] & 0xFFFF) << (16*7))
if __name__ == "__main__": unittest.main()
