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
BITS = 32; LANES = 16; LMASK = (1 << BITS) - 1
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & LMASK) << (BITS * i)
    return out
S2 = [2684354560, 2970685713, 3257016866, 3543348019, 3829679172, 4116010325, 107374182, 393705335, 680036488, 966367641, 1252698794, 1539029947, 1825361100, 2111692253, 2398023406, 2684354559]
S3 = [2952790016, 3525452322, 4098114628, 375809638, 948471944, 1521134250, 2093796556, 2666458862, 3239121168, 3811783474, 89478484, 662140790, 1234803096, 1807465402, 2380127708, 2952790014]
OLD = [0, 1, 15, 16, 17, 31, 32, 4294967264, 305419781, 4294967280, 10, 26, 2147483651, 2147483644, 20, 2882400031]
def model(s2, s3, old, mask, z):
    out = []
    for lane in range(LANES):
        if mask >> lane & 1:
            idx = old[lane] & 31
            out.append(s2[idx] if idx < 16 else s3[idx - 16])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 117, 66, 126, 210], 2, ('x', 18), 274, 6), ([98, 178, 117, 194, 126, 210], 2, ('x', 18), 282, 6), ([98, 50, 5, 199, 126, 248], 15, ('x', 16), 511, 6), ([98, 146, 125, 65, 126, 199], 0, ('x', 31), 257, 6), ([98, 50, 53, 67, 126, 204], 9, ('x', 20), 403, 6), ([98, 18, 93, 197, 126, 197], 8, ('x', 29), 333, 6), ([98, 178, 29, 70, 126, 251], 7, ('x', 19), 454, 6), ([98, 178, 13, 68, 126, 221], 3, ('x', 21), 484, 6), ([98, 50, 101, 66, 126, 230], 12, ('x', 22), 306, 6), ([98, 178, 117, 65, 126, 201], 1, ('x', 17), 273, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermt2d", ("x", a), b, 32, cc, size))
                base = [98, 178, 117, 66, 126, 210]
                bad = []
                for idx, val in [(1, 176), (1, 177), (1, 179), (1, 162), (1, 242), (1, 186), (1, 182), (2, 245), (2, 113), (2, 116), (2, 118), (2, 119), (3, 2), (3, 34), (3, 98), (3, 64), (3, 82), (3, 74), (4, 125), (4, 127), (4, 118), (4, 0), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 65535, 43690, 21845, 32769, 15420, 131071, 131071]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S2), 18: pack(S3)})
                    m.step(dec(mod, [98, 178, 117, 66, 126, 210]))
                    self.assertEqual(m.zmm[2], model(S2, S3, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(S2, S3, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD) | (0xFF << 512), 17: pack(S2), 18: pack(S3)})
                    m.step(dec(mod, [98, 178, 117, 194, 126, 210]))
                    self.assertEqual(m.zmm[2], model(S2, S3, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 0xF00F}, zmm={15: pack(OLD), 31: pack(S2), 16: pack(S3)})
                m.step(dec(mod, [98, 50, 5, 199, 126, 248]))
                self.assertEqual(m.zmm[15], model(S2, S3, OLD, 0xF00F, 1))
                m = machine(mod, k={1: 0x3C3C}, zmm={0: pack(OLD), 16: pack(S2), 31: pack(S3)})
                m.step(dec(mod, [98, 146, 125, 65, 126, 199]))
                self.assertEqual(m.zmm[0], model(S2, S3, OLD, 0x3C3C, 0))
                m = machine(mod, k={3: 0xAAAA}, zmm={9: pack(OLD), 25: pack(S2), 20: pack(S3)})
                m.step(dec(mod, [98, 50, 53, 67, 126, 204]))
                self.assertEqual(m.zmm[9], model(S2, S3, OLD, 0xAAAA, 0))
                m = machine(mod, k={1: 0xB0B0}, zmm={1: pack(OLD), 17: pack(S2)})
                m.step(dec(mod, [98, 178, 117, 65, 126, 201]))
                self.assertEqual(m.zmm[1], model(S2, S2, OLD, 0xB0B0, 0))
    def test_anchors(self):
        for mod in MODULES:
            idx = list(range(16))
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack(idx), 17: pack(S2), 18: pack(S3)})
            m.step(dec(mod, [98, 178, 117, 66, 126, 210]))
            self.assertEqual(m.zmm[2], pack(S2))
            m = machine(mod, k={2: 0xFFFF}, zmm={2: pack([i + 16 for i in idx]), 17: pack(S2), 18: pack(S3)})
            m.step(dec(mod, [98, 178, 117, 66, 126, 210]))
            self.assertEqual(m.zmm[2], pack(S3))
            m = machine(mod, k={2: 0xFF00}, zmm={2: pack(OLD), 17: pack(S2), 18: pack(S3)})
            m.step(dec(mod, [98, 178, 117, 66, 126, 210]))
            self.assertEqual(m.zmm[2], pack(OLD[:8] + [(S2 if OLD[i] & 31 < 16 else S3)[OLD[i] & 15] for i in range(8, 16)]))
if __name__ == "__main__": unittest.main()
