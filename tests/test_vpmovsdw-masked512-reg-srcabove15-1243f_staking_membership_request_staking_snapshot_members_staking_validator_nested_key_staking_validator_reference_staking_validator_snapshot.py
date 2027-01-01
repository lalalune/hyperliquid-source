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
def packw(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
def packd(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFFFFFF) << (32 * i)
    return out
S1 = [2147483647, -2147483648, 32767, 32768, -32768, -32769, 0, 1, -1, 100000, -100000, 12345, -12345, 65535, -65536, 42]
S2 = [-40000, -35000, -30000, -25000, -20000, -15000, -10000, -5000, 0, 5000, 10000, 15000, 20000, 25000, 30000, 35000]
OLD = [40960, 41233, 41506, 41779, 42052, 42325, 42598, 42871, 43144, 43417, 43690, 43963, 44236, 44509, 44782, 45055]
def model(src, old, mask, z):
    out = []
    for i in range(16):
        if mask >> i & 1: out.append(max(-32768, min(32767, src[i])) & 0xFFFF)
        elif z: out.append(0)
        else: out.append(old[i])
    return packw(out)
class MaskedReg512SrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 126, 74, 35, 201], 1, ('x', 17), 2, 6), ([98, 226, 126, 202, 35, 201], 1, ('x', 17), 10, 6), ([98, 226, 126, 73, 35, 192], 0, ('x', 16), 1, 6), ([98, 98, 126, 207, 35, 207], 7, ('x', 25), 15, 6), ([98, 66, 126, 75, 35, 199], 15, ('x', 24), 3, 6), ([98, 194, 126, 204, 35, 224], 8, ('x', 20), 12, 6), ([98, 226, 126, 77, 35, 211], 3, ('x', 18), 5, 6), ([98, 66, 126, 206, 35, 244], 12, ('x', 30), 14, 6), ([98, 226, 126, 74, 35, 250], 2, ('x', 23), 2, 6), ([98, 194, 126, 201, 35, 193], 9, ('x', 16), 9, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovsdw", ("x", a), b, 32, cc, size))
                base = [98, 226, 126, 74, 35, 201]
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 162), (1, 242), (1, 230), (1, 234), (2, 254), (2, 122), (2, 118), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 34), (4, 36), (4, 51), (4, 0), (4, 255), (5, 9), (5, 73), (5, 137)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 1048575, 5, 65280, 4294901760]:
                    m = machine(mod, k={2: mask}, zmm={1: packw(OLD) | (0xFF << 256), 17: packd(S2)})
                    m.step(dec(mod, [98, 226, 126, 74, 35, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[1], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={1: packw(OLD) | (0xFF << 256), 17: packd(S2)})
                    m.step(dec(mod, [98, 226, 126, 202, 35, 201]))
                    self.assertEqual(m.zmm[1], model(S2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF0F0}, zmm={7: packw(OLD), 25: packd(S1)})
                m.step(dec(mod, [98, 98, 126, 207, 35, 207]))
                self.assertEqual(m.zmm[7], model(S1, OLD, 0xF0F0, 1))
                m = machine(mod, k={1: 0x3C3C}, zmm={0: packw(OLD), 16: packd(S1)})
                m.step(dec(mod, [98, 226, 126, 73, 35, 192]))
                self.assertEqual(m.zmm[0], model(S1, OLD, 0x3C3C, 0))
                m = machine(mod, k={3: 0x8181}, zmm={15: packw(OLD), 24: packd(S2)})
                m.step(dec(mod, [98, 66, 126, 75, 35, 199]))
                self.assertEqual(m.zmm[15], model(S2, OLD, 0x8181, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={1: packw(OLD), 17: packd(S2)})
            m.step(dec(mod, [98, 226, 126, 74, 35, 201]))
            self.assertEqual([m.zmm[1] >> (16*i) & 0xFFFF for i in range(16)],
                             [max(-32768, min(32767, v)) & 0xFFFF for v in S2])
            self.assertEqual(m.zmm[1] >> 256, 0)
            m = machine(mod, k={2: 1 << 15}, zmm={1: packw(OLD), 17: packd(S2)})
            m.step(dec(mod, [98, 226, 126, 202, 35, 201]))
            self.assertEqual(m.zmm[1], (max(-32768, min(32767, S2[15])) & 0xFFFF) << (16*15))
            m = machine(mod, k={2: 0xFFFF0000}, zmm={1: packw(OLD), 17: packd(S2)})
            m.step(dec(mod, [98, 226, 126, 74, 35, 201]))
            self.assertEqual(m.zmm[1], packw(OLD))
if __name__ == "__main__": unittest.main()
