import math, struct, sys, unittest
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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC1 = [4609434218613702656, 4609434218613702656, 13832806255468478464, 0, 9223372036854775808, 9218868437227405312, 9221120237041090561, 9221120237041090561]
SRC2 = [4615063718147915776, 13826050856027422720, 13832806255468478464, 9218868437227405312, 4611686018427387904, 18442240474082181120, 9218868437227405312, 18442240474082181120]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def scalef(a, b):
    def isnan(v): return v & 0x7FF0000000000000 == 0x7FF0000000000000 and bool(v & 0x000FFFFFFFFFFFFF)
    def isinf(v): return v & 0x7FFFFFFFFFFFFFFF == 0x7FF0000000000000
    if isnan(a) and a & 0x0008000000000000 and isinf(b):
        return 0 if b >> 63 else 0x7FF0000000000000
    if isnan(a): return a | 0x0008000000000000
    if isnan(b): return b | 0x0008000000000000
    sign = a & 0x8000000000000000
    if isinf(b):
        if a & 0x7FFFFFFFFFFFFFFF == 0 or (isinf(a) and b >> 63): return 0xFFF8000000000000
        return sign if b >> 63 else sign | 0x7FF0000000000000
    if isinf(a) or a & 0x7FFFFFFFFFFFFFFF == 0: return a
    bf = struct.unpack("<d", struct.pack("<Q", b))[0]
    if bf > 3000: return sign | 0x7FF0000000000000
    if bf < -3000: return sign
    af = struct.unpack("<d", struct.pack("<Q", a))[0]
    try: r = math.ldexp(af, math.floor(bf))
    except OverflowError: return sign | 0x7FF0000000000000
    return struct.unpack("<Q", struct.pack("<d", r))[0]
def model(s1, s2, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(scalef(s1[lane], s2[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 64) - 1))
    return pack(out)
class MaskedReg512BothSrcAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 245, 66, 44, 210], 2, ('x', 18), 274, 6), ([98, 178, 245, 194, 44, 210], 2, ('x', 18), 282, 6), ([98, 18, 133, 199, 44, 255], 15, ('x', 31), 511, 6), ([98, 178, 253, 65, 44, 192], 0, ('x', 16), 257, 6), ([98, 50, 149, 67, 44, 204], 9, ('x', 20), 467, 6), ([98, 18, 221, 197, 44, 197], 8, ('x', 29), 333, 6), ([98, 178, 157, 70, 44, 251], 7, ('x', 19), 454, 6), ([98, 178, 141, 68, 44, 221], 3, ('x', 21), 484, 6), ([98, 50, 229, 66, 44, 230], 12, ('x', 22), 306, 6), ([98, 178, 245, 65, 44, 201], 1, ('x', 17), 273, 6), ([98, 146, 189, 65, 44, 232], 5, ('x', 24), 385, 6), ([98, 50, 133, 71, 44, 208], 10, ('x', 16), 503, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vscalefpd", ("x", a), b, 8, cc, size))
                base = [98, 178, 245, 66, 44, 210]
                bad = []
                for idx, val in [(1, 177), (1, 179), (1, 176), (1, 162), (1, 210), (1, 182), (1, 186), (2, 117), (2, 244), (2, 246), (2, 247), (2, 241), (3, 82), (3, 74), (3, 2), (3, 34), (3, 98), (3, 64), (4, 43), (4, 45), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 66, 44, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC1, SRC2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
                    m.step(dec(mod, [98, 178, 245, 194, 44, 210]))
                    self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, mask, 1), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC1)})
                m.step(dec(mod, [98, 18, 133, 199, 44, 255]))
                self.assertEqual(m.zmm[15], model(SRC1, SRC1, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRC1)})
                m.step(dec(mod, [98, 178, 253, 65, 44, 192]))
                self.assertEqual(m.zmm[0], model(SRC1, SRC1, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 29: pack(SRC1), 20: pack(SRC2)})
                m.step(dec(mod, [98, 50, 149, 67, 44, 204]))
                self.assertEqual(m.zmm[9], model(SRC1, SRC2, OLD, 0xAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack(OLD), 20: pack(SRC1), 29: pack(SRC2)})
                m.step(dec(mod, [98, 18, 221, 197, 44, 197]))
                self.assertEqual(m.zmm[8], model(SRC1, SRC2, OLD, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 44, 210]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes[0], 0x4028000000000000)  # 1.5 * 2**floor(3.5) = 12.0
            self.assertEqual(lanes[1], 0x3FE8000000000000)  # 1.5 * 2**floor(-0.5) = 0.75
            self.assertEqual(lanes[2], 0xBFD8000000000000)  # -1.5 * 2**floor(-1.5) = -0.375
            self.assertEqual(lanes[3], 0xFFF8000000000000)  # +0 scaled by +Inf indefinite QNaN
            self.assertEqual(lanes[4], 0x8000000000000000)  # -0 stays -0
            self.assertEqual(lanes[5], 0xFFF8000000000000)  # +Inf scaled by -Inf indefinite QNaN
            self.assertEqual(lanes[6], 0x7FF0000000000000)  # QNaN src1, +Inf src2 gives +Inf
            self.assertEqual(lanes[7], 0)  # QNaN src1, -Inf src2 gives +0
            self.assertEqual(m.zmm[2], model(SRC1, SRC2, OLD, 255, 0))
            extra = [(0x7FF0000000000001, 0x7FF0000000000000, 0x7FF8000000000001), (0x3FF0000000000000, 0x7FF8000000000002, 0x7FF8000000000002), (0x3FF0000000000000, 0x7FF0000000000002, 0x7FF8000000000002), (0x7FEFFFFFFFFFFFFF, 0x3FF0000000000000, 0x7FF0000000000000), (0x0010000000000000, 0xBFF0000000000000, 0x0008000000000000), (0x0000000000000003, 0xBFF0000000000000, 0x0000000000000002), (0x0000000000000001, 0xBFF0000000000000, 0), (0xBFF0000000000000, 0x7FF0000000000000, 0xFFF0000000000000), (0xBFF0000000000000, 0xFFF0000000000000, 0x8000000000000000), (0x3FF0000000000000, 0x40A0000000000000, 0x7FF0000000000000), (0x3FF0000000000000, 0xC0A0000000000000, 0), (0x3FF0000000000000, 0xBFEFFFFFFFFFFFFF, 0x3FE0000000000000)]
            for a, b, want in extra:
                m = machine(mod, k={2: 1}, zmm={2: pack(OLD), 17: pack([a] * 8), 18: pack([b] * 8)})
                m.step(dec(mod, [98, 178, 245, 66, 44, 210]))
                self.assertEqual(m.zmm[2] & ((1 << 64) - 1), want, (hex(a), hex(b)))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 44, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 194, 44, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 17: pack(SRC1), 18: pack(SRC2)})
            m.step(dec(mod, [98, 178, 245, 66, 44, 210]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), 0)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
