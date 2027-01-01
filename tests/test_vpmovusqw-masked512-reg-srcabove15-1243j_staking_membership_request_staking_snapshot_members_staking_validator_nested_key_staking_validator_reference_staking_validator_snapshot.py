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
S1 = [-1, 0, 1, 65535, 65536, -32768, 4886718345, -12345]
S2 = [-2, 65537, 43981, 0, -1, 32767, 65536, 21845]
OLD = [40960, 40961, 40962, 40963, 40964, 40965, 40966, 40967]
def model(src, old, mask, z):
    out = []
    for i in range(8):
        if mask >> i & 1: out.append(0 if src[i] < 0 else 0xFFFF if src[i] > 0xFFFF else src[i])
        elif z: out.append(0)
        else: out.append(old[i])
    return packw(out)
class Masked512RegSrcAbove15DestLow(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 126, 74, 20, 201], 1, ('x', 17), 2, 6), ([98, 226, 126, 202, 20, 201], 1, ('x', 17), 10, 6), ([98, 66, 126, 207, 20, 207], 15, ('x', 25), 15, 6), ([98, 226, 126, 73, 20, 192], 0, ('x', 16), 1, 6), ([98, 98, 126, 77, 20, 255], 7, ('x', 31), 5, 6), ([98, 66, 126, 75, 20, 192], 8, ('x', 24), 3, 6), ([98, 194, 126, 204, 20, 225], 9, ('x', 20), 12, 6), ([98, 226, 126, 78, 20, 210], 2, ('x', 18), 6, 6), ([98, 66, 126, 79, 20, 244], 12, ('x', 30), 7, 6), ([98, 226, 126, 74, 20, 251], 3, ('x', 23), 2, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovusqw", ("x", a), b, 16, cc, size))
                base = [98, 226, 126, 74, 20, 201]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 162), (1, 242), (1, 230), (1, 234), (2, 254), (2, 122), (2, 6), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 50), (4, 52), (4, 36), (4, 21), (4, 19), (4, 0), (4, 255), (5, 9), (5, 73), (5, 137)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 170, 85, 129, 60, 511, 5, 240, 15]:
                    m = machine(mod, k={2: mask}, zmm={1: packw(OLD) | (0xFF << 128), 17: packq(S2)})
                    m.step(dec(mod, [98, 226, 126, 74, 20, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[1], model(S2, OLD, mask, 0), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={1: packw(OLD) | (0xFF << 128), 17: packq(S2)})
                    m.step(dec(mod, [98, 226, 126, 202, 20, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xc5}, zmm={15: packw(OLD), 25: packq(S1)})
                m.step(dec(mod, [98, 66, 126, 207, 20, 207]))
                self.assertEqual(m.zmm[15], model(S1, OLD, 0xc5, 1))
                m = machine(mod, k={1: 0x3c}, zmm={0: packw(OLD), 16: packq(S2)})
                m.step(dec(mod, [98, 226, 126, 73, 20, 192]))
                self.assertEqual(m.zmm[0], model(S2, OLD, 0x3c, 0))
                m = machine(mod, k={5: 0xf3}, zmm={7: packw(OLD), 31: packq(S1)})
                m.step(dec(mod, [98, 98, 126, 77, 20, 255]))
                self.assertEqual(m.zmm[7], model(S1, OLD, 0xf3, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0b101}, zmm={1: packw(OLD), 17: packq(S2)})
            m.step(dec(mod, [98, 226, 126, 74, 20, 201]))
            self.assertEqual([m.zmm[1] >> (16*i) & 0xFFFF for i in range(4)], [0 if S2[0] < 0 else 0xFFFF if S2[0] > 0xFFFF else S2[0], OLD[1], 0 if S2[2] < 0 else 0xFFFF if S2[2] > 0xFFFF else S2[2], OLD[3]])
            m = machine(mod, k={2: 1 << 7}, zmm={1: packw(OLD), 17: packq(S2)})
            m.step(dec(mod, [98, 226, 126, 202, 20, 201]))
            self.assertEqual(m.zmm[1], (0 if S2[7] < 0 else 0xFFFF if S2[7] > 0xFFFF else S2[7]) << (16*7))
if __name__ == "__main__": unittest.main()
