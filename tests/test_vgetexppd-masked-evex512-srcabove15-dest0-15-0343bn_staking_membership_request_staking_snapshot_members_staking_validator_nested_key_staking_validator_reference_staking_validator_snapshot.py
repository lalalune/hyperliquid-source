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
    for i, v in enumerate(vals): out |= (v & ((1 << 64) - 1)) << (64 * i)
    return out
SRC = [4607182418800017408, 4611686018427387904, 4602678819172646912, 13844065254536904704, 0, 9223372036854775808, 9218868437227405312, 18442240474082181120]
SRCB = [9221120237041090561, 9218868437227405313, 1, 2251799813685248, 9218868437227405311, 4503599627370496, 4599075939470750515, 13832806255468478464]
OLD = [1229782938247303441, 2459565876494606882, 3689348814741910323, 4919131752989213764, 6148914691236517205, 7378697629483820646, 8608480567731124087, 9838263505978427528]
def getexp(v):
    exp = (v >> 52) & 0x7FF
    frac = v & ((1 << 52) - 1)
    if exp == 0x7FF:
        return (v | (1 << 51)) if frac else 0x7FF0000000000000
    if exp == 0 and frac == 0:
        return 0xFFF0000000000000
    e = exp - 1023 if exp else frac.bit_length() - 1 - 1074
    return struct.unpack("<Q", struct.pack("<d", float(e)))[0]
def model(s, old, mask, z):
    out = []
    for lane in range(8):
        if mask >> lane & 1: out.append(getexp(s[lane]))
        elif z: out.append(0)
        else: out.append(old[lane] & ((1 << 64) - 1))
    return pack(out)
class MaskedReg512SrcAbove15Dest0To15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 178, 253, 74, 66, 210], 2, ('x', 18), 2, 6), ([98, 178, 253, 202, 66, 210], 2, ('x', 18), 10, 6), ([98, 18, 253, 207, 66, 255], 15, ('x', 31), 15, 6), ([98, 178, 253, 73, 66, 192], 0, ('x', 16), 1, 6), ([98, 50, 253, 75, 66, 204], 9, ('x', 20), 3, 6), ([98, 18, 253, 205, 66, 197], 8, ('x', 29), 13, 6), ([98, 178, 253, 78, 66, 251], 7, ('x', 19), 6, 6), ([98, 178, 253, 76, 66, 221], 3, ('x', 21), 4, 6), ([98, 50, 253, 74, 66, 230], 12, ('x', 22), 2, 6), ([98, 178, 253, 73, 66, 201], 1, ('x', 17), 1, 6), ([98, 146, 253, 73, 66, 232], 5, ('x', 24), 1, 6), ([98, 50, 253, 79, 66, 208], 10, ('x', 16), 7, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vgetexppd", ("x", a), b, 8, cc, size))
                base = [98, 178, 253, 74, 66, 210]
                bad = []
                for idx, val in [(1, 242), (1, 162), (1, 177), (1, 176), (1, 179), (2, 252), (2, 254), (2, 255), (2, 125), (2, 245), (2, 249), (3, 66), (3, 82), (3, 42), (3, 10), (3, 106), (3, 72), (4, 67), (4, 65), (4, 0), (4, 255), (5, 18), (5, 82), (5, 146)]:
                    bb = list(base); bb[idx] = val; bad.append(bb)
                bad.append([0x66] + base); bad.append([0x48] + base)
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 255, 0xAA, 0x55, 0x81, 0x0F, 0xF0, 0x3C]:
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 178, 253, 74, 66, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[2], model(SRC, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRC)})
                    m.step(dec(mod, [98, 178, 253, 202, 66, 210]))
                    self.assertEqual(m.zmm[2], model(SRC, OLD, mask, 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={2: pack(OLD), 18: pack(SRCB)})
                    m.step(dec(mod, [98, 178, 253, 74, 66, 210]))
                    self.assertEqual(m.zmm[2], model(SRCB, OLD, mask, 0), hex(mask))
                m = machine(mod, k={7: 255}, zmm={15: pack(OLD), 31: pack(SRC)})
                m.step(dec(mod, [98, 18, 253, 207, 66, 255]))
                self.assertEqual(m.zmm[15], model(SRC, OLD, 255, 1))
                m = machine(mod, k={1: 0x55}, zmm={0: pack(OLD), 16: pack(SRCB)})
                m.step(dec(mod, [98, 178, 253, 73, 66, 192]))
                self.assertEqual(m.zmm[0], model(SRCB, OLD, 0x55, 0))
                m = machine(mod, k={3: 0xAA}, zmm={9: pack(OLD), 20: pack(SRC)})
                m.step(dec(mod, [98, 50, 253, 75, 66, 204]))
                self.assertEqual(m.zmm[9], model(SRC, OLD, 0xAA, 0))
                m = machine(mod, k={5: 255}, zmm={8: pack(OLD), 29: pack(SRCB)})
                m.step(dec(mod, [98, 18, 253, 205, 66, 197]))
                self.assertEqual(m.zmm[8], model(SRCB, OLD, 255, 1))
    def test_anchors(self):
        for mod in MODULES:
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 66, 210]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes[0], 0)  # getexp(1.0) = 0.0
            self.assertEqual(lanes[1], 0x3FF0000000000000)  # getexp(2.0) = 1.0
            self.assertEqual(lanes[2], 0xBFF0000000000000)  # getexp(0.5) = -1.0
            self.assertEqual(lanes[3], 0x4008000000000000)  # getexp(-8.0) = 3.0, sign ignored
            self.assertEqual(lanes[4], 0xFFF0000000000000)  # getexp(+0) = -Inf
            self.assertEqual(lanes[5], 0xFFF0000000000000)  # getexp(-0) = -Inf
            self.assertEqual(lanes[6], 0x7FF0000000000000)  # getexp(+Inf) = +Inf
            self.assertEqual(lanes[7], 0x7FF0000000000000)  # getexp(-Inf) = +Inf
            self.assertEqual(m.zmm[2], model(SRC, OLD, 255, 0))
            m = machine(mod, k={2: 255}, zmm={2: pack(OLD), 18: pack(SRCB)})
            m.step(dec(mod, [98, 178, 253, 74, 66, 210]))
            lanes = [(m.zmm[2] >> (64 * i)) & ((1 << 64) - 1) for i in range(8)]
            self.assertEqual(lanes[0], 0x7FF8000000000001)  # QNaN payload kept
            self.assertEqual(lanes[1], 0x7FF8000000000001)  # SNaN quieted, payload kept
            self.assertEqual(lanes[2], 0xC090C80000000000)  # smallest denormal 2^-1074 -> -1074.0
            self.assertEqual(lanes[3], 0xC08FF80000000000)  # denormal 2^-1023 -> -1023.0
            self.assertEqual(lanes[4], 0x408FF80000000000)  # max finite -> 1023.0
            self.assertEqual(lanes[5], 0xC08FF00000000000)  # min normal 2^-1022 -> -1022.0
            self.assertEqual(lanes[6], 0xC000000000000000)  # getexp(0.3) = -2.0
            self.assertEqual(lanes[7], 0)  # getexp(-1.5) = 0.0
            self.assertEqual(m.zmm[2], model(SRCB, OLD, 255, 0))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 66, 210])); self.assertEqual(m.zmm[2], pack(OLD))
            m = machine(mod, k={2: 0}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 202, 66, 210])); self.assertEqual(m.zmm[2], 0)
            m = machine(mod, k={2: 128}, zmm={2: pack(OLD), 18: pack(SRC)})
            m.step(dec(mod, [98, 178, 253, 74, 66, 210]))
            self.assertEqual((m.zmm[2] >> 448) & ((1 << 64) - 1), 0x7FF0000000000000)
            self.assertEqual(m.zmm[2] & ((1 << 448) - 1), pack(OLD) & ((1 << 448) - 1))
if __name__ == "__main__": unittest.main()
