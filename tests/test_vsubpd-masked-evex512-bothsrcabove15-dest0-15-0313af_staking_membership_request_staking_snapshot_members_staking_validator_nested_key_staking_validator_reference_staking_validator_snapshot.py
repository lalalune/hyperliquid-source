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
SRC1 = [4609434218613702656, 13835621005235585024, 4636737291354636288, 0, 9223372036854775808, 9218868437227405312, 9214871658872686752, 1]
SRC2 = [4602678819172646912, 13839561654909534208, 4598175219545276416, 9223372036854775808, 0, 4607182418800017408, 18438243695727462560, 1]
OLD = [13830554455654793216, 13830554455654793217, 13830554455654793218, 13830554455654793219, 13830554455654793220, 13830554455654793221, 13830554455654793222, 13830554455654793223]
def sub_bits(a, b):
    if a >> 52 & 0x7FF == 0x7FF and a & ((1 << 52) - 1): return a | (1 << 51)
    if b >> 52 & 0x7FF == 0x7FF and b & ((1 << 52) - 1): return b | (1 << 51)
    if a >> 52 & 0x7FF == 0x7FF and b >> 52 & 0x7FF == 0x7FF and (a >> 63) == (b >> 63):
        return 0xFFF8000000000000
    av = struct.unpack("<d", struct.pack("<Q", a))[0]
    bv = struct.unpack("<d", struct.pack("<Q", b))[0]
    return struct.unpack("<Q", struct.pack("<d", av - bv))[0]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(sub_bits(s1[lane], s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15Dest015(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 67, 92, 210], 2, ('x', 18), 275, 6), ([98, 17, 133, 199, 92, 255], 15, ('x', 31), 511, 6), ([98, 177, 253, 65, 92, 192], 0, ('x', 16), 257, 6), ([98, 49, 149, 69, 92, 204], 9, ('x', 20), 469, 6), ([98, 17, 189, 194, 92, 196], 8, ('x', 28), 394, 6), ([98, 177, 229, 70, 92, 254], 7, ('x', 22), 310, 6), ([98, 177, 157, 68, 92, 201], 1, ('x', 17), 452, 6), ([98, 17, 253, 193, 92, 247], 14, ('x', 31), 265, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vsubpd", ("x", a), b, 8, cc, size))
                base = [98, 177, 245, 67, 92, 210]
                bad = []
                for idx, val in [(1, 241), (1, 161), (1, 176), (1, 178), (1, 179), (1, 185), (1, 181), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 64), (3, 75), (3, 83), (3, 3), (3, 35), (3, 99), (4, 0), (4, 255), (5, 146), (5, 18), (5, 82)]:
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
                        m.step(dec(mod, [98, 177, 245, byte3, 92, 210]))
                        self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[2], m.zmm[2] & ((1 << 128) - 1))
                # both sources same register zmm31, dest zmm15 {z}: x - x
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 133, 199, 92, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFF, 1))
                # dest zmm0, both sources zmm16
                m = machine(mod, k={1: 0xAA}, zmm={0: pack(OLD), 16: pack(SRC2)})
                m.step(dec(mod, [98, 177, 253, 65, 92, 192]))
                self.assertEqual(m.zmm[0], model(SRC2, SRC2, OLD, 0xAA, 0))
    def test_anchors(self):
        for mod in MODULES:
            # 1.5-0.5=1.0, -2.25-(-4.0)=1.75, 100-0.25=99.75,
            # (+0)-(-0)=+0, (-0)-(+0)=-0, inf-1=inf,
            # 1e308-(-1e308)=inf (overflow), min-subnormal - itself = +0
            m = machine(mod, k={3: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 92, 210]))
            self.assertEqual(m.zmm[2], pack([0x3FF0000000000000, 0x3FFC000000000000, 0x4058F00000000000, 0, 0x8000000000000000, 0x7FF0000000000000, 0x7FF0000000000000, 0]))
            # operand order matters: swapped sources negate finite lanes
            m = machine(mod, k={3: 0x07}, zmm={2: pack(OLD), 17: pack(SRC2), 18: pack(SRC1)})
            m.step(dec(mod, [98, 177, 245, 67, 92, 210]))
            self.assertEqual(m.zmm[2] & ((1 << 192) - 1), pack([0xBFF0000000000000, 0xBFFC000000000000, 0xC058F00000000000]) & ((1 << 192) - 1))
            # inf - inf = indefinite QNaN; SNaN src1 quieted with payload kept
            s1 = [0x7FF0000000000000, 0x7FF4000000000001, 0xFFF0000000000000, 0x3FF0000000000000, 0, 0x8000000000000000, 0x8000000000000000, 0]
            s2 = [0x7FF0000000000000, 0x3FF0000000000000, 0x7FF0000000000000, 0x7FF0000000000000, 0, 0x8000000000000000, 0, 0x8000000000000000]
            m = machine(mod, k={3: 0xFF}, zmm={2: pack(OLD), 17: pack(s1), 18: pack(s2)})
            m.step(dec(mod, [98, 177, 245, 67, 92, 210]))
            self.assertEqual(m.zmm[2], pack([0xFFF8000000000000, 0x7FFC000000000001, 0xFFF0000000000000, 0xFFF0000000000000, 0, 0, 0x8000000000000000, 0]))
            # mask 0 merging keeps old dest, mask 0 {z} zeroes
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 92, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 195, 92, 210])); self.assertEqual(m.zmm[2], 0)
            # only top lane written, rest merged
            m = machine(mod, k={3: 0x80}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 92, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x80, 0))
if __name__ == "__main__": unittest.main()
