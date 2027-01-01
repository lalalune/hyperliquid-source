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
SRC1 = [4607182418800017408, 4611686018427387904, 13830554455654793216, 0, 9223372036854775808, 9221120237041090561, 9219994337134247938, 18442240474082181120]
SRC2 = [4611686018427387904, 4607182418800017408, 13835058055282163712, 9223372036854775808, 0, 4609434218613702656, 4613937818241073152, 13840687554816376832]
OLD = [13830554455654793216, 13830554455654793217, 13830554455654793218, 13830554455654793219, 13830554455654793220, 13830554455654793221, 13830554455654793222, 13830554455654793223]
def f64(bits): return struct.unpack("<d", struct.pack("<Q", bits))[0]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            v = s1[lane] if f64(s1[lane]) > f64(s2[lane]) else s2[lane]
            if v & 0x7FF0000000000000 == 0x7FF0000000000000 and v & 0x000FFFFFFFFFFFFF and not v & 0x0008000000000000:
                v |= 0x0008000000000000
            out.append(v)
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15Dest015(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 67, 95, 210], 2, ('x', 18), 275, 6), ([98, 17, 133, 199, 95, 255], 15, ('x', 31), 511, 6), ([98, 177, 253, 65, 95, 192], 0, ('x', 16), 257, 6), ([98, 49, 149, 69, 95, 204], 9, ('x', 20), 469, 6), ([98, 17, 189, 194, 95, 196], 8, ('x', 28), 394, 6), ([98, 177, 229, 70, 95, 254], 7, ('x', 22), 310, 6), ([98, 177, 157, 68, 95, 201], 1, ('x', 17), 452, 6), ([98, 17, 253, 193, 95, 247], 14, ('x', 31), 265, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vmaxpd", ("x", a), b, 8, cc, size))
                base = [98, 177, 245, 67, 95, 210]
                bad = []
                for idx, val in [(1, 161), (1, 241), (1, 176), (1, 178), (1, 179), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 64), (3, 75), (3, 83), (3, 3), (3, 35), (3, 99), (4, 94), (4, 93), (4, 0), (5, 146), (5, 18), (5, 82)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for z, byte3 in [(0, 67), (1, 195)]:
                    for mask in [0, 0xFF, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                        m = machine(mod, k={3: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                        m.step(dec(mod, [98, 177, 245, byte3, 95, 210]))
                        self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[2], m.zmm[2] & ((1 << 128) - 1))
                # both sources same register zmm31, dest zmm15 {z}
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 133, 199, 95, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFF, 1))
                # dest zmm0, both sources zmm16
                m = machine(mod, k={1: 0xAA}, zmm={0: pack(OLD), 16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 253, 65, 95, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, OLD, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            # src2 wins on NaN in either source and on
            # both-zero of either sign; SNaN src1 lost
            m = machine(mod, k={3: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 95, 210]))
            self.assertEqual(m.zmm[2], pack([0x4000000000000000, 0x4000000000000000, 0xBFF0000000000000, 0x8000000000000000, 0x0000000000000000, 0x3FF8000000000000, 0x4008000000000000, 0xC014000000000000]))
            # NaN src2 propagates with payload, SNaN src2
            # quieted, infinities and denormals ordered
            s1 = [0x3FF0000000000000, 0x3FF0000000000000, 0x7FF4000000000002, 0x7FF0000000000000, 0xFFF0000000000000, 0x0000000000000001, 0x8000000000000001, 0x4000000000000000]
            s2 = [0x7FF8000000000007, 0x7FF4000000000002, 0x7FF8000000000009, 0x7FF0000000000000, 0xFFF0000000000000, 0x0000000000000000, 0x8000000000000000, 0x7FF0000000000000]
            m = machine(mod, k={3: 0xFF}, zmm={2: pack(OLD), 17: pack(s1), 18: pack(s2)})
            m.step(dec(mod, [98, 177, 245, 67, 95, 210]))
            self.assertEqual(m.zmm[2], pack([0x7FF8000000000007, 0x7FFC000000000002, 0x7FF8000000000009, 0x7FF0000000000000, 0xFFF0000000000000, 0x0000000000000001, 0x8000000000000000, 0x7FF0000000000000]))
            self.assertEqual(m.zmm[2], model(s1, s2, OLD, 0xFF, 0))
            # mask 0 merging keeps old dest, mask 0 {z} zeroes
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 95, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 195, 95, 210])); self.assertEqual(m.zmm[2], 0)
            # only top lane written, rest merged
            m = machine(mod, k={3: 0x80}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 95, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x80, 0))
if __name__ == "__main__": unittest.main()
