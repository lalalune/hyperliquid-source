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
SRC1 = [4609434218613702656, 13835058055282163712, 0, 9223372036854775808, 9218868437227405312, 4614500768194494464, 9214871658872686752, 1]
SRC2 = [4611686018427387904, 4616752568008179712, 4617315517961601024, 13837309855095848960, 4611686018427387904, 13826050856027422720, 4611686018427387904, 4611686018427387904]
OLD = [4621256167635550208, 4620693217682128896, 4619567317775286272, 4618441417868443648, 4617315517961601024, 4616189618054758400, 4613937818241073152, 4611686018427387904]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1:
            a = struct.unpack("<d", struct.pack("<Q", s1[lane]))[0]
            b = struct.unpack("<d", struct.pack("<Q", s2[lane]))[0]
            out.append(struct.unpack("<Q", struct.pack("<d", a * b))[0])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512BothSrcAbove15Dest015(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 177, 245, 67, 89, 210], 2, ('x', 18), 275, 6), ([98, 177, 245, 195, 89, 210], 2, ('x', 18), 283, 6), ([98, 17, 133, 199, 89, 255], 15, ('x', 31), 511, 6), ([98, 177, 253, 65, 89, 192], 0, ('x', 16), 257, 6), ([98, 49, 149, 69, 89, 204], 9, ('x', 20), 469, 6), ([98, 17, 189, 194, 89, 196], 8, ('x', 28), 394, 6), ([98, 177, 229, 70, 89, 254], 7, ('x', 22), 310, 6), ([98, 177, 157, 68, 89, 201], 1, ('x', 17), 452, 6), ([98, 17, 253, 193, 89, 247], 14, ('x', 31), 265, 6), ([98, 177, 141, 66, 89, 221], 3, ('x', 21), 482, 6), ([98, 49, 229, 66, 89, 230], 12, ('x', 22), 306, 6), ([98, 145, 189, 69, 89, 232], 5, ('x', 24), 389, 6), ([98, 49, 133, 71, 89, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vmulpd", ("x", a), b, 8, cc, size))
                base = [98, 177, 245, 67, 89, 210]
                bad = []
                for idx, val in [(1, 178), (1, 176), (1, 179), (1, 161), (1, 241), (2, 117), (2, 241), (2, 244), (2, 246), (2, 247), (3, 64), (3, 75), (3, 83), (3, 3), (3, 35), (3, 99), (4, 88), (4, 90), (4, 0), (5, 146), (5, 18), (5, 82)]:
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
                        m.step(dec(mod, [98, 177, 245, byte3, 89, 210]))
                        self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, z), (z, hex(mask)))
                        self.assertEqual(m.xmm[2], m.zmm[2] & ((1 << 128) - 1))
                m = machine(mod, k={7: 0xFF}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 17, 133, 199, 89, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 0xFF, 1))
                m = machine(mod, k={1: 0xAA}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 177, 253, 65, 89, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0xAA, 0))
                m = machine(mod, k={5: 0xFF}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 49, 149, 69, 89, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xFF, 0))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={3: 0xFF}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 89, 210]))
            lanes = [(m.zmm[2] >> (64 * i)) & 0xFFFFFFFFFFFFFFFF for i in range(8)]
            # 1.5*2=3, -2*4.5=-9, 0*5=0, -0*-3=+0, inf*2=inf,
            # 3.25*-0.5=-1.625, 1e308*2=inf, min-subnormal*2
            self.assertEqual(lanes, [4613937818241073152, 13844628204490326016, 0, 0, 9218868437227405312, 13833369205421899776, 9218868437227405312, 2])
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 89, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={3: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 195, 89, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={3: 0x80}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 177, 245, 67, 89, 210]))
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 0x80, 0))
            self.assertEqual((m.zmm[2] >> 448) & 0xFFFFFFFFFFFFFFFF, 2)
if __name__ == "__main__": unittest.main()
