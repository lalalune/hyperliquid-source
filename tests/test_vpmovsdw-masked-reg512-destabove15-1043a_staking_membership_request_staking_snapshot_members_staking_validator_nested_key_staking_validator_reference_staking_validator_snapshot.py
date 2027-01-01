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
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 126, 74, 35, 225], 17, ('x', 4), 2, 6), ([98, 178, 126, 202, 35, 225], 17, ('x', 4), 10, 6), ([98, 130, 126, 207, 35, 231], 31, ('x', 20), 15, 6), ([98, 178, 126, 73, 35, 192], 16, ('x', 0), 1, 6), ([98, 34, 126, 74, 35, 249], 17, ('x', 31), 2, 6), ([98, 130, 126, 75, 35, 192], 24, ('x', 16), 3, 6), ([98, 18, 126, 205, 35, 201], 25, ('x', 9), 13, 6), ([98, 162, 126, 78, 35, 204], 20, ('x', 17), 6, 6), ([98, 162, 126, 74, 35, 201], 17, ('x', 17), 2, 6), ([98, 2, 126, 76, 35, 230], 30, ('x', 28), 4, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpmovsdw", ("x", a), b, 32, cc, size))
                base = [98, 178, 126, 74, 35, 225]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 242), (1, 186), (1, 182), (2, 254), (2, 122), (2, 124), (2, 125), (2, 127), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (3, 66), (4, 34), (4, 36), (4, 0), (4, 255), (5, 33), (5, 97), (5, 161)]:
                    b = list(base); b[idx] = val; bad.append(b)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 1048575, 5, 65280, 4294901760]:
                    m = machine(mod, k={2: mask}, zmm={17: packw(OLD) | (0xFF << 256), 4: packd(S2)})
                    m.step(dec(mod, [98, 178, 126, 74, 35, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: packw(OLD) | (0xFF << 256), 4: packd(S2)})
                    m.step(dec(mod, [98, 178, 126, 202, 35, 225]))
                    self.assertEqual(m.zmm[17], model(S2, OLD, mask, 1), hex(mask))
                alias_old = [(packd(S1) >> (16 * i)) & 0xFFFF for i in range(16)]
                m = machine(mod, k={2: 0xb0b0}, zmm={17: packd(S1)})
                m.step(dec(mod, [98, 162, 126, 74, 35, 201]))
                self.assertEqual(m.zmm[17], model(S1, alias_old, 0xb0b0, 0))
                m = machine(mod, k={5: 0xc0c0}, zmm={25: packw(OLD), 9: packd(S2)})
                m.step(dec(mod, [98, 18, 126, 205, 35, 201]))
                self.assertEqual(m.zmm[25], model(S2, OLD, 0xc0c0, 1))
                m = machine(mod, k={7: 0xf0f0}, zmm={31: packw(OLD), 20: packd(S1)})
                m.step(dec(mod, [98, 130, 126, 207, 35, 231]))
                self.assertEqual(m.zmm[31], model(S1, OLD, 0xf0f0, 1))
    def test_anchors(self):
        for mod in MODULES:
            # signed saturation anchors: extremes clamp, in-range pass through
            m = machine(mod, k={2: 0xFFFF}, zmm={17: packw(OLD), 4: packd(S2)})
            m.step(dec(mod, [98, 178, 126, 74, 35, 225]))
            self.assertEqual([m.zmm[17] >> (16*i) & 0xFFFF for i in range(16)],
                             [max(-32768, min(32767, v)) & 0xFFFF for v in S2])
            self.assertEqual(m.zmm[17] >> 256, 0)
            # lone mask bit 15 takes dword 15 saturated, rest zeroed with {z}
            m = machine(mod, k={2: 1 << 15}, zmm={17: packw(OLD), 4: packd(S2)})
            m.step(dec(mod, [98, 178, 126, 202, 35, 225]))
            self.assertEqual(m.zmm[17], (max(-32768, min(32767, S2[15])) & 0xFFFF) << (16*15))
            # mask bits above 15 ignored
            m = machine(mod, k={2: 0xFFFF0000}, zmm={17: packw(OLD), 4: packd(S2)})
            m.step(dec(mod, [98, 178, 126, 74, 35, 225]))
            self.assertEqual(m.zmm[17], packw(OLD))
if __name__ == "__main__": unittest.main()
