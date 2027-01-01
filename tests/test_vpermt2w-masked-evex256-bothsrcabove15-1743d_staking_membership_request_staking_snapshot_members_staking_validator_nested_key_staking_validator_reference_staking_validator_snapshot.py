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
BITS = 16; LANES = 16; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S2 = [65504, 4671, 16, 65519, 32769, 32766, 17, 4622, 65506, 29, 65490, 32781, 3, 32764, 19, 65516]
S3 = [45056, 49425, 53794, 58163, 62532, 1365, 5734, 10103, 14472, 18841, 23210, 27579, 31948, 36317, 40686, 45055]
OLD = [49152, 57890, 1092, 9830, 18568, 27306, 36044, 44782, 53520, 62258, 5460, 14198, 22936, 31674, 40412, 49150]
def model(s2, s3, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            idx = s2[lane] & 31
            out.append(old[idx] if idx < 16 else s3[idx - 16])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg256BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 34, 125, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 162, 125, 210], 2, ('x', 18), 282, 6), ([98, 50, 133, 167, 125, 248], 15, ('x', 16), 511, 6), ([98, 146, 253, 33, 125, 199], 0, ('x', 31), 257, 6), ([98, 50, 181, 35, 125, 204], 9, ('x', 20), 403, 6), ([98, 18, 221, 165, 125, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 38, 125, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 36, 125, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 34, 125, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 33, 125, 201], 1, ('x', 17), 273, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2w", ("x", a), b, 8, cc, size))
                base = [98, 178, 245, 34, 125, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 2), (3, 66), (3, 98), (3, 32), (3, 50), (3, 42), (4, 126), (4, 124), (4, 118), (4, 0), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 42405, 23130, 1114111, 174762]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S2), 18: pack(S3)})
                    m.step(dec(mod, [98, 178, 245, 34, 125, 210]))
                    self.assertEqual(m.zmm[2], model(S2, S3, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S2, S3, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S2), 18: pack(S3)})
                    m.step(dec(mod, [98, 178, 245, 162, 125, 210]))
                    self.assertEqual(m.zmm[2], model(S2, S3, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xAAAA}, zmm={15: pack(OLD), 31: pack(S2), 16: pack(S3)})
                m.step(dec(mod, [98, 50, 133, 167, 125, 248]))
                self.assertEqual(m.zmm[15], model(S2, S3, OLD, 0xAAAA, 1))
                m = machine(mod, k={1: 0x6666}, zmm={0: pack(OLD), 16: pack(S2), 31: pack(S3)})
                m.step(dec(mod, [98, 146, 253, 33, 125, 199]))
                self.assertEqual(m.zmm[0], model(S2, S3, OLD, 0x6666, 0))
                m = machine(mod, k={3: 0xA5A5}, zmm={9: pack(OLD), 25: pack(S2), 20: pack(S3)})
                m.step(dec(mod, [98, 50, 181, 35, 125, 204]))
                self.assertEqual(m.zmm[9], model(S2, S3, OLD, 0xA5A5, 0))
                m = machine(mod, k={1: 0xB5B5}, zmm={1: pack(OLD), 17: pack(S2)})
                m.step(dec(mod, [98, 178, 245, 33, 125, 201]))
                self.assertEqual(m.zmm[1], model(S2, S2, OLD, 0xB5B5, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(list(range(16))), 18: pack(S3)})
            m.step(dec(mod, [98, 178, 245, 34, 125, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(OLD), 17: pack(list(range(16,32))), 18: pack(S3)})
            m.step(dec(mod, [98, 178, 245, 34, 125, 210]))
            self.assertEqual(m.zmm[2], pack(S3))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(S2), 18: pack(S3)})
            m.step(dec(mod, [98, 178, 245, 34, 125, 210]))
            self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD) | (0xFF << 256), 17: pack(S2), 18: pack(S3)})
            m.step(dec(mod, [98, 178, 245, 162, 125, 210]))
            self.assertEqual(m.zmm[2], 0)
if __name__ == "__main__": unittest.main()
