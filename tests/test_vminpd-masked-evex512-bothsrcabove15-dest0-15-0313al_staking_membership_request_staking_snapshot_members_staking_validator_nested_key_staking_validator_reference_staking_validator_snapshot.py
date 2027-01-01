import struct, sys, unittest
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
SRC1 = [4607182418800017408, 4611686018427387904, 13830554455654793216, 0, 9223372036854775808, 9218868437227405312, 13840687554816376832, 9221120237041090561]
SRC2 = [4611686018427387904, 4607182418800017408, 13835058055282163712, 9223372036854775808, 0, 4617315517961601024, 18442240474082181120, 4613937818241073152]
OLD = [13830554455654793216, 13830554455654793217, 13830554455654793218, 13830554455654793219, 13830554455654793220, 13830554455654793221, 13830554455654793222, 13830554455654793223]
def f64(b): return struct.unpack("<d", b.to_bytes(8, "little"))[0]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(s1[lane] if f64(s1[lane]) < f64(s2[lane]) else s2[lane])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15Dest015(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 66, 93, 210], 2, ('x', 18), 274, 6), ([98, 177, 245, 194, 93, 210], 2, ('x', 18), 282, 6), ([98, 17, 133, 199, 93, 255], 15, ('x', 31), 511, 6), ([98, 177, 253, 65, 93, 192], 0, ('x', 16), 257, 6), ([98, 49, 149, 67, 93, 204], 9, ('x', 20), 467, 6), ([98, 17, 221, 197, 93, 197], 8, ('x', 29), 333, 6), ([98, 177, 157, 70, 93, 251], 7, ('x', 19), 454, 6), ([98, 177, 141, 68, 93, 221], 3, ('x', 21), 484, 6), ([98, 49, 229, 66, 93, 230], 12, ('x', 22), 306, 6), ([98, 177, 245, 65, 93, 201], 1, ('x', 17), 273, 6), ([98, 145, 189, 65, 93, 232], 5, ('x', 24), 385, 6), ([98, 49, 133, 71, 93, 208], 10, ('x', 16), 503, 6), ([98, 17, 253, 193, 93, 247], 14, ('x', 31), 265, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vminpd", ("x", a), b, 8, cc, size))
                base = [98, 177, 245, 66, 93, 210]
                bad = []
                for idx, val in [(1, 176), (1, 178), (1, 179), (1, 161), (1, 241), (1, 185), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 64), (3, 2), (3, 34), (3, 98), (3, 82), (3, 74), (4, 92), (4, 94), (4, 0), (5, 146), (5, 18), (5, 82)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z, byte3 in [(0, 66), (1, 194)]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                        m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                        m.step(dec(mod, [98, 177, 245, byte3, 93, 210]))
                        self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[2], m.zmm[2] & ((1 << 128) - 1))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 133, 199, 93, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0xAA}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 253, 65, 93, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0xAA, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 149, 67, 93, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            # Intel MIN: first<second picks first, else second.
            # Lanes: 1<2 ->1, 2>1 ->1(second), -1>-2 ->-2(second),
            # +0 vs -0 -> -0(second), -0 vs +0 -> +0(second),
            # +inf vs 5 ->5, -5 vs -inf ->-inf, QNaN first vs 3 ->3.
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 66, 93, 210]))
            self.assertEqual(m.zmm[2], pack([SRC1[0], SRC2[1], SRC2[2], SRC2[3], SRC2[4], SRC2[5], SRC2[6], SRC2[7]]))
            # NaN second source propagates with its payload
            s2 = list(SRC2); s2[0] = 0x7FF8000000000042
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(s2)})
            m.step(dec(mod, [98, 177, 245, 66, 93, 210]))
            self.assertEqual(m.zmm[2] & 0xFFFFFFFFFFFFFFFF, 0x7FF8000000000042)
            # equal values yield second source bit pattern
            s1 = [0x3FF0000000000000] * 8; s2b = [0x3FF0000000000000] * 8
            m = machine(mod, k={2: 0xFF}, zmm={2: pack(OLD), 17: pack(s1), 18: pack(s2b)})
            m.step(dec(mod, [98, 177, 245, 66, 93, 210])); self.assertEqual(m.zmm[2], pack(s2b))
            # mask 0 merging keeps old, mask 0 {z} zeroes, top lane only
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 66, 93, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 194, 93, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 0x80}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 66, 93, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x80, 0))
if __name__ == "__main__": unittest.main()
